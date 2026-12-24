-- What the report's two filters, for the PDF and for Word, have in common:
-- Go puts this text before each of them.

-- the HTML reader keeps data-* attributes with or without their prefix
local function attr(el, k)
  return el.attributes[k] or el.attributes['data-' .. k] or ''
end

local function hex(s)
  if s ~= nil and s:match('^%x%x%x%x%x%x$') then return s end
  return 'A3AFC2'
end

-- text in capitals, also its letters outside ASCII
local upper = (pandoc.text or require 'text').upper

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

-- Hands a picture of the report to pandoc, which may read no file itself: Go
-- wrote it into the folder pandoc runs in.
local function media(img)
  local kind = img.src:match('^picture%-%d+%.(%a+)$') or img.src:match('^logo%.(%a+)$')
  local file = kind and io.open(img.src, 'rb')
  if not file then return nil end
  pandoc.mediabag.insert(img.src, 'image/' .. kind, file:read('a'))
  file:close()
  return img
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
-- need, the others share the rest, and o.wrap(cell, width) is called for their
-- cells. pandoc gives equal widths to a table with a line break in a cell; that
-- one gets the widths of its text too, and with o.always every table does.
-- o.gap is the space between two columns and o.pad what a column has beside
-- its text, in characters. o.part is the part of the line the table has and
-- o.line its characters. With more columns than o.most (20) there is no line
-- to share: such a table stays as it is. The tables of the test coverage come
-- with their widths, the same for all of them (coverage.go).
local function fit(tbl, o)
  local n, wide, given = #tbl.colspecs, {}, o.always
  if n > (o.most or 20) then return nil end
  if tbl.classes:includes('rp-coverage') then
    local line, specs = (o.line or LINE) - o.gap * (n - 1), pandoc.List()
    for i = 1, n do specs:insert({ tbl.colspecs[i][1], (tbl.colspecs[i][2] or 1 / n) * (o.part or 1) }) end
    eachCell(tbl, function(cell, i)
      if o.wrap then o.wrap(cell, specs[i][2] * line) end
    end)
    tbl.colspecs = specs
    return tbl
  end
  for i = 1, n do
    wide[i] = 1
    given = given or (tbl.colspecs[i][2] or 0) > 0
  end
  eachCell(tbl, function(cell, i) wide[i] = math.max(wide[i], need(cell) + o.pad) end)
  local line = (o.line or LINE) - o.gap * (n - 1)
  local room, sum = line * (o.part or 1), 0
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
      if o.wrap and not kept[i] then o.wrap(cell, wide[i]) end
    end)
  end
  local specs = pandoc.List()
  for i = 1, n do specs:insert({ tbl.colspecs[i][1], wide[i] / line }) end
  tbl.colspecs = specs
  return tbl
end

