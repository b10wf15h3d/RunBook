local nmap = require "nmap"

description = [[
Ask the SQL Browser service (UDP 1434) which SQL Server instances it knows, and print one line for each. Nmap's
ms-sql-info prints nothing when only this port is scanned, and service detection shows just the first instance, so
RunBook's MSSQL module uses this. It only reads: one request, CLNT_UCAST_EX, which every SQL client can send.
]]

author = "RunBook"
license = "Same as Nmap--See https://nmap.org/book/man-legal.html"
categories = {"discovery", "safe"}

portrule = function() return true end

action = function(host, port)
  local socket = nmap.new_socket("udp")
  socket:set_timeout(10000)
  local status, data = socket:connect(host, port, "udp")
  if status then status, data = socket:send("\3") end
  if status then status, data = socket:receive() end
  socket:close()
  if not status then
    return "no reply: " .. tostring(data)
  end
  if data:byte(1) ~= 5 or #data < 4 then
    return "unexpected reply"
  end
  local lines = {}
  -- ServerName;DB01;InstanceName;SQLEXPRESS;IsClustered;No;Version;15.0.2000.5;tcp;50123;;ServerName;...
  for entry in (data:sub(4) .. ";;"):gmatch("(ServerName;.-);;") do
    lines[#lines + 1] = "instance: " .. entry:gsub("[%c\128-\255]", "?"):sub(1, 400)
  end
  return #lines > 0 and table.concat(lines, "\n") or "no instances"
end
