-- YARS report theme: turns the report HTML's marked parts into the
-- template's LaTeX commands (report.latex). Values are escaped by pandoc's
-- LaTeX writer; colours are checked to be six hex digits. theme.lua stands
-- before it.

-- without smart, as pandoc writes the rest of a PDF: a curly quote or a dash
-- stays the character it is. With it they are `` or --, of which the fonts
-- make nothing (report.latex)
local function tex(inlines)
  local s = pandoc.write(pandoc.Pandoc({ pandoc.Plain(inlines) }), 'latex-smart')
  return (s:gsub('%s+$', ''))
end

local function str(s)
  if s == nil or s == '' then return '' end
  return tex({ pandoc.Str(s) })
end

local function raw(s) return pandoc.RawBlock('latex', s) end

local function first(s, class)
  if s[class] and s[class][1] then return tex(s[class][1].content) end
  return ''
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

-- a label of the cover, whose column has room for some 20 capitals: a longer
-- word may break anywhere
local function label(s)
  local out = pandoc.List()
  for word in s:gmatch('%S+') do
    if #out > 0 then out:insert(pandoc.Space()) end
    out:insert(pandoc.Str(word))
  end
  return tex(pandoc.Plain(out):walk(breaks(16, 0)).content)
end

local function cover(div)
  local s = spans(div)
  local bar, counts, meta = {}, {}, {}
  -- the overall risk, over the bar; its tag is the cover's only one
  local risk, above = s['rp-risklabel'] and s['rp-sev'] and s['rp-sev'][1], ''
  if risk then
    -- on a full cover the space over the title gives what the line takes
    above = '\\renewcommand{\\yarsabove}{62mm minus 12mm}\n'
    table.insert(bar, string.format('\\yarsrisk{%s}{%s}{%s}{%s}', first(s, 'rp-risklabel'),
      hex(attr(risk, 'bg')), hex(attr(risk, 'fg')), str(upper(pandoc.utils.stringify(risk.content)))))
  end
  for _, sp in ipairs(s['rp-seg'] or {}) do
    local w = tonumber(attr(sp, 'w')) or 0
    table.insert(bar, string.format('\\yarsseg{%s}{%.1f}', hex(attr(sp, 'color')), w))
    table.insert(counts, tex(sp.content))
  end
  for _, sp in ipairs(s['rp-m'] or {}) do
    table.insert(meta, string.format('\\yarsmeta{%s}{%s}', label(attr(sp, 'k')), tex(sp:walk(words).content)))
  end
  return raw(above .. string.format('\\yarscover{%s}{%s}{%s}{%s}{%s}{%s}{%s}',
    first(s, 'rp-brand'), first(s, 'rp-kicker'), first(s, 'rp-title'), first(s, 'rp-sub'),
    table.concat(bar), table.concat(counts, '\\hspace{5mm}'), table.concat(meta)))
end

local function fhead(div)
  local s = spans(div)
  local title = s['rp-ftitle'] and tex(s['rp-ftitle'][1]:walk(words).content) or ''
  return raw(string.format('\\yarsfinding{%s}{%s}{%s}{%s}{%s}{%s}{%s}',
    hex(attr(div, 'bg')), hex(attr(div, 'fg')), str(upper(attr(div, 'sev'))),
    first(s, 'rp-fid'), title, first(s, 'rp-score'), first(s, 'rp-vec')))
end

-- about how many lines the highest cell of a row has
local function lines(row, specs)
  local most = 1
  for i, cell in ipairs(row and row.cells or {}) do
    local w = specs[i] and specs[i][2] or 0
    if w > 0 then most = math.max(most, math.ceil(1.15 * need(cell) / (w * LINE))) end
  end
  return most
end

-- the mm that a name (yarssub, from Header below) and the first row of the table
-- under it take: 5 for a line, and what the name, the rules and the distances do
local function room(name, tbl)
  if name and name.t == 'RawBlock' and name.text:sub(1, 9) == '\\yarssub{' and tbl and tbl.t == 'Table' then
    local n = lines(tbl.head.rows[1], tbl.colspecs) + lines(tbl.bodies[1] and tbl.bodies[1].body[1], tbl.colspecs)
    return math.min(28 + 5 * n, 200)
  end
end

-- a name stays on the page of the table under it, and so does the head of a
-- finding before them, whose title of up to four lines takes 40 mm. Before
-- other text the head and the first lines have 70.
local keep = {
  Blocks = function(list)
    local out = pandoc.List()
    for i, el in ipairs(list) do
      local own = room(el, list[i + 1])
      if own then out:insert(raw(string.format('\\yarskeep{%dmm}', own))) end
      if el.t == 'RawBlock' and el.text == '\\yarsgap' then
        el = raw(string.format('\\yarsgap{%dmm}', math.max(70, 40 + (room(list[i + 2], list[i + 3]) or 0))))
      end
      out:insert(el)
    end
    return out
  end,
}

local blocks = {
  -- over 20 columns letters of half the size and next to no space between them
  Table = function(tbl)
    local small = #tbl.colspecs > 20
    local function wrap(cell, width)
      cell.contents = pandoc.Div(cell.contents):walk(breaks(math.max(width - 2, 1), 0)).content
    end
    if not small then return fit(tbl, { gap = 3, pad = 1, wrap = wrap }) end
    if not fit(tbl, { gap = 0.5, pad = 1, wrap = wrap, line = 2 * LINE, most = 60, always = true }) then return nil end
    return { raw('\\begingroup\\tiny\\setlength{\\tabcolsep}{0.7pt}'), tbl, raw('\\endgroup') }
  end,
  Div = function(div)
    if div.classes:includes('rp-cover') then return cover(div) end
    if div.classes:includes('rp-fhead') then return fhead(div) end
    if div.classes:includes('rp-newpage') then return raw('\\clearpage') end
    if div.classes:includes('rp-gap') then return raw('\\yarsgap') end
  end,
  -- section names inside findings: small muted capitals, not in contents
  Header = function(h)
    if h.level == 2 then
      return raw('\\yarssub{' .. str(upper(pandoc.utils.stringify(h.content))) .. '}')
    end
  end,
  CodeBlock = function(cb)
    local text = cb.text:gsub('\\end{Verbatim}', '\\end {Verbatim}')
    return raw('\\begin{Verbatim}[breaklines,breakanywhere,fontsize=\\small,frame=leftline,framerule=2pt,rulecolor=\\color{yarsorange},framesep=3mm]\n'
      .. text .. '\n\\end{Verbatim}')
  end,
}

local inlines = {
  Image = media,
  Span = function(sp)
    if sp.classes:includes('rp-sev') then
      return pandoc.RawInline('latex', string.format('\\yarstag{%s}{%s}{%s}',
        hex(attr(sp, 'bg')), hex(attr(sp, 'fg')), str(upper(pandoc.utils.stringify(sp.content)))))
    end
  end,
}

return { blocks, keep, inlines, words }
