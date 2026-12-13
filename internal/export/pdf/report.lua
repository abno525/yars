-- YARS report theme: turns the report HTML's marked parts into the
-- template's LaTeX commands (report.latex). Values are escaped by pandoc's
-- LaTeX writer; colours are checked to be six hex digits.

local function tex(inlines)
  local s = pandoc.write(pandoc.Pandoc({ pandoc.Plain(inlines) }), 'latex')
  return (s:gsub('%s+$', ''))
end

local function str(s)
  if s == nil or s == '' then return '' end
  return tex({ pandoc.Str(s) })
end

-- the HTML reader keeps data-* attributes with or without their prefix
local function attr(el, k)
  return el.attributes[k] or el.attributes['data-' .. k] or ''
end

local function hex(s)
  if s ~= nil and s:match('^%x%x%x%x%x%x$') then return s end
  return 'E6E8EC'
end

local function raw(s) return pandoc.RawBlock('latex', s) end

-- spans of a block by their first class, in order
local function spans(el)
  local out = {}
  el:walk({
    Span = function(sp)
      local c = sp.classes[1]
      if c then
        out[c] = out[c] or {}
        table.insert(out[c], sp)
      end
    end,
  })
  return out
end

local function first(s, class)
  if s[class] and s[class][1] then return tex(s[class][1].content) end
  return ''
end

local function cover(div)
  local s = spans(div)
  local bar, counts, meta = {}, {}, {}
  for _, sp in ipairs(s['rp-seg'] or {}) do
    local w = tonumber(attr(sp, 'w')) or 0
    table.insert(bar, string.format('\\yarsseg{%s}{%.1f}', hex(attr(sp, 'color')), w))
    table.insert(counts, tex(sp.content))
  end
  for _, sp in ipairs(s['rp-m'] or {}) do
    table.insert(meta, string.format('\\yarsmeta{%s}{%s}', str(attr(sp, 'k')), tex(sp.content)))
  end
  return raw(string.format('\\yarscover{%s}{%s}{%s}{%s}{%s}{%s}{%s}',
    first(s, 'rp-brand'), first(s, 'rp-kicker'), first(s, 'rp-title'), first(s, 'rp-sub'),
    table.concat(bar), table.concat(counts, '\\hspace{5mm}'), table.concat(meta)))
end

-- a word in pieces that LaTeX may break between: its characters, or only
-- after its signs; never before an accent that joins a letter
local function pieces(text, make, signsOnly)
  local out, piece, sign = pandoc.List(), '', false
  local function cut()
    if #out > 0 then out:insert(pandoc.RawInline('latex', '\\yarsbreak{}')) end
    out:insert(make(piece))
    piece = ''
  end
  for _, c in utf8.codes(text) do
    local joins = (c >= 0x300 and c <= 0x36F) or c == 0x200D or (c >= 0xFE00 and c <= 0xFE0F)
    if piece ~= '' and not joins and (sign or not signsOnly) then cut() end
    piece = piece .. utf8.char(c)
    sign = c < 128 and utf8.char(c):match('%W') ~= nil
  end
  cut()
  return out
end

-- a filter that lets words and code of more than max characters break: a
-- URL, a request or a hash would run off the page. A word of at most plain
-- characters breaks after its signs only, the rest is LaTeX's to hyphenate.
local function breaks(max, plain)
  return {
    Str = function(el)
      local n = utf8.len(el.text)
      if n > max then return pieces(el.text, pandoc.Str, n <= plain) end
    end,
    Code = function(el)
      if utf8.len(el.text) > max then return pieces(el.text, pandoc.Code, false) end
    end,
  }
end
local words = breaks(12, 30)

local function fhead(div)
  local s = spans(div)
  local title = s['rp-ftitle'] and tex(s['rp-ftitle'][1]:walk(words).content) or ''
  return raw(string.format('\\yarsfinding{%s}{%s}{%s}{%s}{%s}{%s}{%s}',
    hex(attr(div, 'bg')), hex(attr(div, 'fg')), str(attr(div, 'sev'):upper()),
    first(s, 'rp-fid'), title, first(s, 'rp-score'), first(s, 'rp-vec')))
end

-- characters of body text a line holds, a little under what the fonts give
local LINE = 88

-- the characters a cell's longest line needs
local function need(cell)
  local most, line = 0, 0
  pandoc.Div(cell.contents):walk({
    Inline = function(el)
      if el.t == 'Str' then
        local _, capitals = el.text:gsub('%u', '')
        line = line + utf8.len(el.text) + 0.4 * capitals
      elseif el.t == 'Code' then
        line = line + 1.2 * utf8.len(el.text)
      elseif el.t == 'Space' or el.t == 'SoftBreak' then
        line = line + 1
      elseif el.t == 'LineBreak' then
        most, line = math.max(most, line), 0
      elseif el.t == 'Image' then
        line = line + 40 -- scaled to its column: half a line
      elseif el.t == 'Span' and el.classes:includes('rp-sev') then
        line = math.max(line, 13) -- the tag's fixed width
      end
    end,
  })
  return math.max(most, line)
end

-- calls fn(cell, column) for each cell of one column
local function eachCell(tbl, fn)
  local function rows(list)
    for _, row in ipairs(list) do
      local col = 1
      for _, cell in ipairs(row.cells) do
        if cell.col_span == 1 then fn(cell, col) end
        col = col + cell.col_span
      end
    end
  end
  rows(tbl.head.rows)
  for _, b in ipairs(tbl.bodies) do
    rows(b.head)
    rows(b.body)
  end
  rows(tbl.foot.rows)
end

-- A table without column widths has columns that never wrap: a long reason,
-- title or URL would run off the page. One that needs more than the line
-- gets widths: the columns that need less than their share keep what they
-- need, the others share the rest. pandoc gives equal widths to a table with
-- a line break in a cell; that one gets the widths of its text too.
-- Over 20 columns there is no line to share: such a table stays as it is.
local function fit(tbl)
  local n, wide, given = #tbl.colspecs, {}, false
  if n > 20 then return nil end
  for i = 1, n do
    wide[i] = 1
    given = given or (tbl.colspecs[i][2] or 0) > 0
  end
  eachCell(tbl, function(cell, i) wide[i] = math.max(wide[i], need(cell) + 1) end)
  local room, sum = LINE - 3 * (n - 1), 0
  for i = 1, n do sum = sum + wide[i] end
  if sum <= room and not given then return nil end
  local kept = {}
  if sum > room then
    local rest, open = room, n
    repeat
      local again = false
      for i = 1, n do
        if not kept[i] and wide[i] <= rest / open then
          kept[i], again = true, true
          rest, open = rest - wide[i], open - 1
        end
      end
    until not again
    for i = 1, n do
      if not kept[i] then wide[i] = rest / open end
    end
    eachCell(tbl, function(cell, i)
      if not kept[i] then cell.contents = pandoc.Div(cell.contents):walk(breaks(wide[i] - 2, 0)).content end
    end)
  end
  local specs = pandoc.List()
  for i = 1, n do specs:insert({ tbl.colspecs[i][1], wide[i] / room }) end
  tbl.colspecs = specs
  return tbl
end

local blocks = {
  Table = fit,
  Div = function(div)
    if div.classes:includes('rp-cover') then return cover(div) end
    if div.classes:includes('rp-fhead') then return fhead(div) end
  end,
  -- section names inside findings: small muted capitals, not in contents
  Header = function(h)
    if h.level == 2 then
      return raw('\\yarssub{' .. str(pandoc.utils.stringify(h.content):upper()) .. '}')
    end
  end,
  CodeBlock = function(cb)
    local text = cb.text:gsub('\\end{Verbatim}', '\\end {Verbatim}')
    return raw('\\begin{Verbatim}[breaklines,breakanywhere,fontsize=\\small,frame=leftline,framerule=2pt,rulecolor=\\color{yarsorange},framesep=3mm]\n'
      .. text .. '\n\\end{Verbatim}')
  end,
}

local inlines = {
  Span = function(sp)
    if sp.classes:includes('rp-sev') then
      return pandoc.RawInline('latex', string.format('\\yarstag{%s}{%s}{%s}',
        hex(attr(sp, 'bg')), hex(attr(sp, 'fg')), str(pandoc.utils.stringify(sp.content):upper())))
    end
  end,
}

return { blocks, inlines, words }
