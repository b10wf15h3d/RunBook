local nmap = require "nmap"

description = [[
Send INFO to one Redis port and print the first line of the answer. Nmap's redis-info prints nothing both when the
server asks for a password and when it never answers, so RunBook's Redis module uses this to tell the two apart.
It only reads.
]]

author = "RunBook"
license = "Same as Nmap--See https://nmap.org/book/man-legal.html"
categories = {"discovery", "safe"}

portrule = function() return true end

action = function(host, port)
  local socket = nmap.new_socket()
  socket:set_timeout(10000)
  local status, data = socket:connect(host, port)
  if status then status, data = socket:send("INFO server\r\n") end
  if status then status, data = socket:receive_lines(1) end
  socket:close()
  if not status then
    return "no reply: " .. tostring(data)
  end
  return "reply: " .. data:match("^[^\r\n]*"):sub(1, 200)
end
