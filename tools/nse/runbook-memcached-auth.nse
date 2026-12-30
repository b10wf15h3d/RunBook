local nmap = require "nmap"

description = [[
Ask one Memcached port for statistics and print the first line of the answer. Nmap's memcached-info prints nothing
both when the server asks for a login and when it never answers, so RunBook's Memcached module uses this to tell
the two apart. It only reads.
]]

author = "RunBook"
license = "Same as Nmap--See https://nmap.org/book/man-legal.html"
categories = {"discovery", "safe"}

portrule = function() return true end

local function ask(host, port, request)
  local socket = nmap.new_socket()
  socket:set_timeout(10000)
  local status, data = socket:connect(host, port)
  if status then status, data = socket:send(request) end
  if status then status, data = socket:receive() end
  socket:close()
  return status, data
end

action = function(host, port)
  local status, text = ask(host, port, "stats\r\n")
  if status and (text:match("^STAT ") or text:match("^CLIENT_ERROR unauthenticated")) then
    return "reply: " .. text:match("^[^\r\n]*")
  end
  -- With SASL on, memcached only speaks its binary protocol, so ask for statistics that way too.
  local answered, binary = ask(host, port, "\128\16" .. ("\0"):rep(22))
  if answered and #binary >= 8 and binary:byte(1) == 0x81 then
    return ("reply: binary status %d"):format(binary:byte(7) * 256 + binary:byte(8))
  end
  if status then
    return "reply: " .. text:match("^[^\r\n]*"):sub(1, 200)
  end
  return "no reply: " .. tostring(text)
end
