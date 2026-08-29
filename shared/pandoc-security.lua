-- Keep Pandoc's useful Markdown extensions while preventing the HTML/PDF
-- writers from carrying active document attributes and unsafe destinations.

local function decode_percent_escapes(value)
  local decoded = tostring(value or "")
  for _ = 1, 4 do
    local next_value = decoded:gsub("%%(%x%x)", function(hex)
      return string.char(tonumber(hex, 16))
    end)
    if next_value == decoded then break end
    decoded = next_value
  end
  return decoded
end

local function normalize_url_for_check(value)
  local normalized = decode_percent_escapes(value)
  normalized = normalized:gsub("[%z\1-\32\127]", "")
  return normalized:gsub("^%s+", "")
end

local function url_scheme(value)
  return normalize_url_for_check(value):match("^([A-Za-z][A-Za-z0-9+.-]*):")
end

local function is_local_file_url(value)
  local host = normalize_url_for_check(value):match("^file://([^/%?#]*)")
  return not host or host == "" or host:lower() == "localhost"
end

local function is_safe_url(value, kind)
  local url = normalize_url_for_check(value)
  local scheme = url_scheme(url)
  if not scheme then return true end

  scheme = scheme:lower()
  if kind == "image" then
    if scheme == "http" or scheme == "https" then return true end
    if scheme == "file" then return is_local_file_url(url) end
    if scheme == "data" then
      return url:lower():match("^data:image/(png|gif|jpe?g|webp|avif|bmp);base64,") ~= nil
    end
    return false
  end

  return scheme == "http" or scheme == "https" or scheme == "mailto" or scheme == "tel"
end

local safe_attribute_names = {
  ["id"] = true,
  ["title"] = true,
  ["role"] = true,
  ["target"] = true,
  ["rel"] = true,
  ["width"] = true,
  ["height"] = true,
  ["align"] = true,
  ["colspan"] = true,
  ["rowspan"] = true,
  ["scope"] = true,
  ["start"] = true,
  ["type"] = true,
}

local function sanitize_attr(attr)
  if not attr then return end
  local attributes = {}
  for _, pair in ipairs(attr.attributes or {}) do
    local name = tostring(pair[1] or ""):lower()
    if name ~= "style" and not name:match("^on[a-z]")
      and (safe_attribute_names[name] or name:match("^aria%-") or name:match("^data%-")) then
      table.insert(attributes, { name, tostring(pair[2] or "") })
    end
  end
  attr.attributes = attributes
end

local function sanitize_element(element)
  sanitize_attr(element.attr)
  return element
end

local unsafe_math_commands = {
  "input", "include", "openin", "openout", "read", "write", "closein", "closeout",
  "ifeof", "newread", "newwrite", "immediate", "shipout", "special",
  "catcode", "def", "gdef", "xdef", "edef", "let", "futurelet",
  "csname", "endcsname", "expandafter", "noexpand", "unexpanded",
  "every", "newcommand", "renewcommand", "providecommand", "declare",
  "usepackage", "requirepackage", "documentclass", "href", "url", "hyperlink",
  "directlua", "latelua", "luaexec", "luacode", "pythontex",
}

local function has_unsafe_math_command(value)
  local text = tostring(value or ""):lower():gsub("%%[^\n]*", "")
  for _, command in ipairs(unsafe_math_commands) do
    if text:match("\\" .. "@*" .. command .. "%f[^%a@]") then return true end
  end
  return text:match("\\" .. "@*write%s*18%f[^%d]") ~= nil
end

local function sanitize_math(element)
  if has_unsafe_math_command(element.text) then
    -- A Str is escaped by every writer, unlike Math, whose contents are TeX.
    return pandoc.Str(element.text)
  end
  return element
end

local function sanitize_image(element)
  sanitize_element(element)
  if element.src and not is_safe_url(element.src, "image") then
    return element.caption
  end
  return element
end

local function sanitize_link(element)
  sanitize_element(element)
  if element.target and not is_safe_url(element.target, "link") then
    return element.content
  end
  return element
end

local function sanitize_raw(element)
  local format = tostring(element.format or ""):lower()
  if format == "html" or format == "html5"
    or ((format == "tex" or format == "latex") and not tostring(FORMAT):match("latex")) then
    return pandoc.Str(element.text)
  end
  return element
end

function Pandoc(document)
  local filter = {
    Code = sanitize_element,
    CodeBlock = sanitize_element,
    Div = sanitize_element,
    Header = sanitize_element,
    Image = sanitize_image,
    Link = sanitize_link,
    Math = sanitize_math,
    Span = sanitize_element,
    Table = sanitize_element,
    RawInline = sanitize_raw,
    RawBlock = sanitize_raw,
  }
  if pandoc.Figure ~= nil then filter.Figure = sanitize_element end

  local walked = pandoc.walk_block(pandoc.Div(document.blocks), filter)
  document.blocks = walked.content
  return document
end
