-- YARS Word theme: turns the report HTML's marked parts into Word's own
-- elements (OpenXML), with the styles of reference/word/styles.xml. Every text
-- goes through x(), colours are checked to be six hex digits. The elements of a
-- paragraph's and a run's properties stand in the order the format fixes: Word
-- does not open a file that has another. theme.lua stands before it.

local A4 = { w = 11906, h = 16838 } -- twips (1/20 pt), as all lengths here
local TEXT = 9184 -- the width between the margins
local function mm(n) return math.floor(n * 56.693 + 0.5) end
local function emu(twips) return twips * 635 end

-- text for XML, without the characters XML does not hold
local function x(s)
  s = s:gsub('[%c\127]', function(c) return (c == '\t' or c == '\n') and ' ' or '' end)
  s = s:gsub('\239\191[\190\191]', '')
  return (s:gsub('[&<>"]', { ['&'] = '&amp;', ['<'] = '&lt;', ['>'] = '&gt;', ['"'] = '&quot;' }))
end

local function plain(inlines) return x(pandoc.utils.stringify(inlines)) end

local function first(s, class)
  if s[class] and s[class][1] then return plain(s[class][1].content) end
  return ''
end

-- a run: text (or other content) with a character style and more properties
local function run(text, style, more)
  return '<w:r><w:rPr>' .. (style and '<w:rStyle w:val="' .. style .. '"/>' or '') .. (more or '') .. '</w:rPr>'
    .. (text:match('^<') and text or '<w:t xml:space="preserve">' .. text .. '</w:t>') .. '</w:r>'
end

local function par(style, runs, more)
  return '<w:p><w:pPr><w:pStyle w:val="' .. style .. '"/>' .. (more or '') .. '</w:pPr>' .. (runs or '') .. '</w:p>'
end

local function raw(s) return pandoc.RawBlock('openxml', s) end

-- numbers of bookmarks and drawings, above those pandoc gives
local last = 900000
local function id()
  last = last + 1
  return last
end

-- A drawing that floats over or behind the text. Programs that do not know it
-- show instead.
local WPS = 'http://schemas.microsoft.com/office/word/2010/wordprocessingShape'
local function shape(o)
  local n = id()
  return '<w:r><mc:AlternateContent xmlns:mc="http://schemas.openxmlformats.org/markup-compatibility/2006">'
    .. '<mc:Choice xmlns:wps="' .. WPS .. '" Requires="wps"><w:drawing>'
    .. '<wp:anchor xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing" distT="0" distB="0" distL="0" distR="0" simplePos="0" relativeHeight="'
    .. n .. '" behindDoc="' .. (o.behind and 1 or 0) .. '" locked="0" layoutInCell="1" allowOverlap="1"><wp:simplePos x="0" y="0"/>'
    .. o.place .. '<wp:extent cx="' .. emu(o.w) .. '" cy="' .. emu(o.h) .. '"/><wp:effectExtent l="0" t="0" r="0" b="0"/><wp:wrapNone/>'
    .. '<wp:docPr id="' .. n .. '" name="' .. o.name .. '"/><wp:cNvGraphicFramePr/>'
    .. '<a:graphic xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><a:graphicData uri="' .. WPS .. '"><wps:wsp><wps:cNvSpPr'
    .. (o.text and ' txBox="1"' or '') .. '/><wps:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="' .. emu(o.w) .. '" cy="' .. emu(o.h)
    .. '"/></a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom><a:solidFill><a:srgbClr val="' .. o.fill
    .. '"/></a:solidFill><a:ln><a:noFill/></a:ln></wps:spPr>' .. (o.text and '<wps:txbx><w:txbxContent>' .. o.text .. '</w:txbxContent></wps:txbx>' or '')
    .. '<wps:bodyPr lIns="0" tIns="0" rIns="0" bIns="0" anchor="ctr"/></wps:wsp></a:graphicData></a:graphic></wp:anchor></w:drawing></mc:Choice>'
    .. '<mc:Fallback>' .. (o.instead or '') .. '</mc:Fallback></mc:AlternateContent></w:r>'
end

-- a table's frame: its columns' widths, without borders
local function grid(widths, more)
  local sum, cols = 0, ''
  for _, w in ipairs(widths) do
    sum = sum + w
    cols = cols .. '<w:gridCol w:w="' .. w .. '"/>'
  end
  return '<w:tbl><w:tblPr><w:tblStyle w:val="TableNormal"/>' .. (more or '') .. '<w:tblW w:w="' .. sum .. '" w:type="dxa"/><w:tblLayout w:type="fixed"/></w:tblPr><w:tblGrid>'
    .. cols .. '</w:tblGrid>'
end

local function cell(width, content, more)
  return '<w:tc><w:tcPr><w:tcW w:w="' .. width .. '" w:type="dxa"/>' .. (more or '') .. '</w:tcPr>' .. content .. '</w:tc>'
end

local function fill(colour) return '<w:shd w:val="clear" w:color="auto" w:fill="' .. colour .. '"/>' end

-- widths of the capitals of Arial Bold, in thousandths of the font's size
local CAPS = { A = 722, B = 722, C = 722, D = 722, E = 667, F = 611, G = 778, H = 722, I = 278, J = 556, K = 722, L = 611, M = 833,
  N = 722, O = 778, P = 667, Q = 778, R = 722, S = 667, T = 611, U = 722, V = 667, W = 944, X = 667, Y = 667, Z = 611, [' '] = 278 }

-- A severity tag, 18 mm (50 pt) wide with any label of 7 pt: en spaces on both
-- sides, which are kept at the end of a line, and what is left between the
-- letters. A label too long for it gets narrower letters, as in the PDF.
local function tag(label, bg, fg)
  label = upper(label)
  local width, n = 0, utf8.len(label) or #label
  for c in label:gmatch(utf8.charpattern) do width = width + (CAPS[c] or 700) * 7 / 1000 end
  local pad = math.max(1, (50 - width) // 7)
  local apart = math.max(0, math.floor((50 - width - 7 * pad) / (n + 2 * pad) * 20 + 0.5))
  local narrow = math.min(100, math.floor(50 / (width + 7 * pad) * 100))
  local space = string.rep('\226\128\130', math.tointeger(pad))
  return run(space .. x(label) .. space, 'SeverityTag', '<w:b/><w:bCs/><w:color w:val="' .. fg .. '"/><w:spacing w:val="' .. apart
    .. '"/>' .. (narrow < 100 and '<w:w w:val="' .. narrow .. '"/>' or '') .. '<w:bdr w:val="single" w:sz="12" w:space="0" w:color="' .. bg .. '"/>' .. fill(bg))
end

-- The contents of a cell in the letters of a table of very many columns: half
-- the size, as in the PDF. A character style's size counts more than the
-- paragraph's, so code gets its own. Go takes the space between the columns.
local function tiny(contents)
  if #contents == 0 then return { raw(par('TableTiny')) } end
  return { pandoc.Div(contents, pandoc.Attr('', {}, { ['custom-style'] = 'Table Tiny' })):walk({
    Plain = function(p) return pandoc.Para(p.content) end,
    Code = function(c) return pandoc.RawInline('openxml', run(x(c.text), 'VerbatimChar', '<w:sz w:val="9"/><w:szCs w:val="9"/>')) end,
  }) }
end

-- Gives the tables and pictures in blocks the room they have, in millimetres:
-- less than the text's in a list, a quotation or a table's column. A table gets
-- the widths of its text. One without a cell is no table in Word, and two in a
-- row would be one. A picture comes with the size it has on a page of its own.
local WIDE = TEXT / 56.693
local LIST, QUOTE, CELL = 12.7, 16, 3 -- what they take of the room
local function inRoom(content, room)
  room = math.max(room, 10)
  local function items(list)
    local out = pandoc.List()
    for _, item in ipairs(list.content) do out:insert(inRoom(item, room - LIST)) end
    list.content = out
    return list, false
  end
  return pandoc.Div(content):walk({
    traverse = 'topdown',
    BulletList = items,
    OrderedList = items,
    BlockQuote = function(q)
      q.content = inRoom(q.content, room - QUOTE)
      return q, false
    end,
    Table = function(tbl)
      local cells = 0
      eachCell(tbl, function() cells = cells + 1 end)
      if cells == 0 then return {}, false end
      local small = #tbl.colspecs > 20
      tbl = fit(tbl, { always = true, gap = 0, pad = small and 1.5 or 3, part = room / WIDE, line = small and 2 * LINE, most = 60 }) or tbl
      eachCell(tbl, function(cell, i)
        if small then cell.contents = tiny(cell.contents) end
        cell.contents = inRoom(cell.contents, WIDE * (tbl.colspecs[i][2] or 1 / #tbl.colspecs) - CELL)
      end)
      return { tbl, raw(par('TableGap')) }, false
    end,
    Image = function(img)
      local w, h = tonumber((attr(img, 'width'):match('^([%d.]+)mm$'))), tonumber((attr(img, 'height'):match('^([%d.]+)mm$')))
      if not w or not h or w <= room then return nil end
      img.attributes.width = string.format('%.1fmm', room)
      img.attributes.height = string.format('%.1fmm', math.max(h * room / w, 0.1))
      return img
    end,
  }).content
end

local C = {} -- the brand's colours, the logo's size and the word for the contents, from the metadata

local function cover(div)
  local s, out = spans(div), pandoc.List()
  -- the colour of the whole page
  out:insert(raw(par('CoverLine', shape({
    name = 'Cover', behind = true, w = A4.w, h = A4.h, fill = C.cover,
    place = '<wp:positionH relativeFrom="page"><wp:posOffset>0</wp:posOffset></wp:positionH><wp:positionV relativeFrom="page"><wp:posOffset>0</wp:posOffset></wp:positionV>',
  }))))
  -- the logo or the name, and the classification in a box at the right
  local label = s['rp-class'] and pandoc.utils.stringify(s['rp-class'][1].content) or ''
  local class = ''
  if label ~= '' then
    class = run('\194\160' .. x(label) .. '\194\160', nil, '<w:b/><w:bCs/><w:color w:val="' .. C.mark .. '"/><w:sz w:val="14"/><w:szCs w:val="14"/><w:bdr w:val="single" w:sz="4" w:space="0" w:color="' .. C.mark .. '"/>')
  end
  local right = label == '' and mm(10) or math.min(mm(80), 400 + 115 * utf8.len(label))
  local function corner(w) return fill(C.cover) .. '<w:vAlign w:val="bottom"/>', w end
  local open = grid({ TEXT - right, right }) .. '<w:tr><w:tc><w:tcPr><w:tcW w:w="' .. TEXT - right .. '" w:type="dxa"/>' .. corner() .. '</w:tcPr>'
  local close = '</w:tc>' .. cell(right, par('Cover', class, '<w:jc w:val="right"/>'), corner()) .. '</w:tr></w:tbl>'
  local w, h = C.logo:match('^([%d.]+) ([%d.]+)$')
  if w then
    local logo = media(pandoc.Image(s['rp-brand'] and s['rp-brand'][1].content or {}, 'logo.png', '', { width = w .. 'mm', height = h .. 'mm' }))
    out:insert(raw(open))
    out:insert(pandoc.Div({ pandoc.Para({ logo }) }, pandoc.Attr('', {}, { ['custom-style'] = 'Cover Brand' })))
    out:insert(raw(close))
  else
    out:insert(raw(open .. par('CoverBrand', run(first(s, 'rp-brand'))) .. close))
  end
  -- the overall risk is a line of its own below them; its tag is the cover's
  -- only one
  local risk, above, line = s['rp-risklabel'] and s['rp-sev'] and s['rp-sev'][1], nil, ''
  if risk then
    above = '<w:spacing w:after="200"/>'
    line = par('CoverRisk', run(first(s, 'rp-risklabel')) .. run('  ')
      .. tag(pandoc.utils.stringify(risk.content), hex(attr(risk, 'bg')), hex(attr(risk, 'fg'))))
  end
  out:insert(raw(par('CoverKicker', run(first(s, 'rp-kicker'))) .. par('CoverTitle', run(first(s, 'rp-title')))
    .. par('CoverSubtitle', run(first(s, 'rp-sub')), above) .. line))
  -- the severities: a row with a cell for each, and their counts
  local widths, cells, counts = {}, {}, {}
  for _, sp in ipairs(s['rp-seg'] or {}) do
    local w = math.max(20, mm(tonumber(attr(sp, 'w')) or 0))
    table.insert(widths, w)
    table.insert(cells, cell(w, par('Cover', '', '<w:spacing w:line="20" w:lineRule="exact"/>'),
      '<w:tcBorders><w:right w:val="single" w:sz="12" w:space="0" w:color="' .. C.cover .. '"/></w:tcBorders>' .. fill(hex(attr(sp, 'color')))))
    table.insert(counts, plain(sp.content))
  end
  if #cells > 0 then
    out:insert(raw(grid(widths) .. '<w:tr><w:trPr><w:trHeight w:val="198" w:hRule="exact"/></w:trPr>' .. table.concat(cells) .. '</w:tr></w:tbl>'
      .. par('CoverCounts', run(table.concat(counts, '\194\160\194\160\194\160\194\160')))))
  end
  -- the facts, at the foot of the page
  local facts, quarter = {}, TEXT // 4
  for _, sp in ipairs(s['rp-m'] or {}) do
    table.insert(facts, cell(quarter, par('CoverLabel', run(x(attr(sp, 'k')))) .. par('CoverValue', run(plain(sp.content))),
      '<w:tcBorders><w:top w:val="single" w:sz="4" w:space="0" w:color="' .. C.rule .. '"/></w:tcBorders>' .. fill(C.cover)))
  end
  out:insert(raw(grid({ quarter, quarter, quarter, quarter },
    '<w:tblpPr w:leftFromText="0" w:rightFromText="0" w:vertAnchor="margin" w:horzAnchor="margin" w:tblpX="1" w:tblpYSpec="bottom"/>')
    .. '<w:tr>' .. table.concat(facts) .. '</w:tr></w:tbl>'))
  -- the cover is a section: one without a head and a foot
  out:insert(raw(par('Cover', '', '<w:spacing w:line="20" w:lineRule="exact"/><w:sectPr><w:pgSz w:w="' .. A4.w .. '" w:h="' .. A4.h
    .. '"/><w:pgMar w:top="1587" w:right="1361" w:bottom="1474" w:left="1361" w:header="737" w:footer="680" w:gutter="0"/></w:sectPr>')))
  return out
end

local toc, chapters = {}, 0

-- a heading the contents lead to
local function heading(style, level, runs, entry, more)
  local n = id()
  table.insert(toc, { style = 'TOC' .. level, name = '_Toc' .. n, text = entry })
  return par(style, '<w:bookmarkStart w:id="' .. n .. '" w:name="_Toc' .. n .. '"/>' .. runs .. '<w:bookmarkEnd w:id="' .. n .. '"/>', more)
end

local function chapter(h, more)
  local name = plain(h.content)
  if not h.classes:includes('unnumbered') then
    chapters = chapters + 1
    name = chapters .. ' · ' .. name
  end
  return raw(heading('Heading1', 1, run(name), run(name), more))
end

-- a finding's head: a bar in the severity's colour beside its number and title
-- and, below, the severity and the vector; the score in a box at the right.
-- newpage: a page starts here; gap: the space after the finding before it.
local function fhead(div, newpage, gap)
  local s = spans(div)
  local bg, fg = hex(attr(div, 'bg')), hex(attr(div, 'fg'))
  local number, title, score, sev = first(s, 'rp-fid'), first(s, 'rp-ftitle'), first(s, 'rp-score'), attr(div, 'sev')
  local bar = '<w:pBdr><w:left w:val="single" w:sz="48" w:space="11" w:color="' .. bg .. '"/></w:pBdr>'
  local room = '<w:ind w:left="340" w:right="1134"/>'
  local box = shape({
    name = 'CVSS ' .. number, w = 794, h = 794, fill = C.ink, instead = '<w:t xml:space="preserve">  CVSS ' .. score .. '</w:t>',
    place = '<wp:positionH relativeFrom="margin"><wp:align>right</wp:align></wp:positionH><wp:positionV relativeFrom="paragraph"><wp:posOffset>-' .. emu(500) .. '</wp:posOffset></wp:positionV>',
    text = par('FindingScore', run(score)) .. par('FindingScore', run('CVSS', nil, '<w:b w:val="0"/><w:bCs w:val="0"/><w:sz w:val="10"/><w:szCs w:val="10"/>')),
  })
  return raw(heading('Heading2', 2, run(number, 'FindingID') .. run('<w:tab/>') .. run(title), run(number) .. run('<w:tab/>') .. run(title),
      (newpage or '') .. bar ..'<w:tabs><w:tab w:val="left" w:pos="907"/></w:tabs><w:spacing' .. (gap or '') .. ' w:after="120"/>' .. room)
    .. par('FindingRating', box .. (sev ~= '' and tag(sev, bg, fg) .. run('  ') or '') .. run(first(s, 'rp-vec'), 'CVSSVector'), bar .. room))
end

-- The contents as Word makes them, with a link to each heading. Word counts
-- the pages itself: the numbers come with its Update Table.
local function contents()
  local out = { '<w:sdt><w:sdtPr><w:docPartObj><w:docPartGallery w:val="Table of Contents"/><w:docPartUnique/></w:docPartObj></w:sdtPr><w:sdtContent>'
    .. par('TOCHeading', run(x(C.contents))) }
  for i, e in ipairs(toc) do
    local begin = i > 1 and '' or '<w:r><w:fldChar w:fldCharType="begin"/></w:r><w:r><w:instrText xml:space="preserve"> TOC \\o "1-2" \\h \\z \\u </w:instrText></w:r><w:r><w:fldChar w:fldCharType="separate"/></w:r>'
    table.insert(out, par(e.style, begin .. '<w:hyperlink w:anchor="' .. e.name .. '" w:history="1">' .. e.text .. '</w:hyperlink>'))
  end
  table.insert(out, par('TableGap', '<w:r><w:fldChar w:fldCharType="end"/></w:r>') .. '</w:sdtContent></w:sdt>')
  return raw(table.concat(out))
end

-- the last block in a list, through the lists in it
local function lastIn(b)
  if b and (b.t == 'BulletList' or b.t == 'OrderedList') then
    local item = b.content[#b.content]
    return item and lastIn(item[#item])
  end
  return b
end

-- A list whose points stand close ends without the space a paragraph has after
-- it. What follows gets it, but for a heading and a later finding, which have
-- their own, and the end of the page.
local function gaps(list)
  local out = pandoc.List()
  for i, b in ipairs(list) do
    out:insert(b)
    local after, tail = list[i + 1], lastIn(b)
    local own = after and (after.t == 'Header' or after.t == 'Div' and (after.classes:includes('rp-fhead') or after.classes:includes('rp-newpage') or after.classes:includes('rp-gap')))
    if after and tail ~= b and tail and tail.t == 'Plain' and not own then
      out:insert(raw(par('ListGap')))
    end
  end
  return out
end

local blocks = {
  -- a section's name is below the finding's title, which is a heading 2
  Header = function(h)
    h.level, h.identifier = math.min(h.level + 1, 9), ''
    return h
  end,
  CodeBlock = function(cb) return pandoc.CodeBlock(cb.text) end, -- without a language: no colours
}

local inlines = {
  Image = media,
  Span = function(sp)
    if sp.classes:includes('rp-sev') then
      return pandoc.RawInline('openxml', tag(pandoc.utils.stringify(sp.content), hex(attr(sp, 'bg')), hex(attr(sp, 'fg'))))
    end
  end,
}

function Pandoc(doc)
  for _, k in ipairs({ 'cover', 'rule', 'mark', 'ink' }) do C[k] = hex(pandoc.utils.stringify(doc.meta['yars-' .. k] or '')) end
  for _, k in ipairs({ 'logo', 'contents' }) do C[k] = pandoc.utils.stringify(doc.meta['yars-' .. k] or '') end
  local out, front = pandoc.List(), 0
  local newpage -- the next chapter or finding starts a page
  local gap -- the next finding stands 12 mm below the one before it
  for _, b in ipairs(pandoc.Div(doc.blocks):walk({ Blocks = gaps }).content) do
    if b.t == 'Div' and b.classes:includes('rp-cover') then
      out:extend(cover(b))
      front = #out
    elseif b.t == 'Div' and b.classes:includes('rp-fhead') then
      out:insert(fhead(b, newpage, gap))
      newpage, gap = nil, nil
    elseif b.t == 'Div' and b.classes:includes('rp-newpage') then
      newpage = '<w:pageBreakBefore/>'
    elseif b.t == 'Div' and b.classes:includes('rp-gap') then
      gap = ' w:before="680"'
    elseif b.t == 'Header' and b.level == 1 then
      out:insert(chapter(b, newpage))
      newpage = nil
    else
      out:extend(pandoc.Div(inRoom({ b }, WIDE)):walk(blocks):walk(inlines).content)
    end
  end
  out:insert(front + 1, contents())
  -- a title in the metadata would be printed over the cover
  return pandoc.Pandoc(out, { lang = doc.meta.lang })
end
