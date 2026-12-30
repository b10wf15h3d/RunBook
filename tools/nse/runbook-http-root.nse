local http = require "http"

description = [[
GET / on one port and print the status code and the start of the body. RunBook's Elasticsearch module uses
it to read the node banner: Nmap has no script of its own that prints a response body. Redirects aren't followed.
]]

author = "RunBook"
license = "Same as Nmap--See https://nmap.org/book/man-legal.html"
categories = {"discovery", "safe"}

portrule = function() return true end

action = function(host, port)
  local response = http.get(host, port, "/", {redirect_ok = false, no_cache = true})
  if not response or not response.status then
    return "no HTTP response"
  end
  return ("status: %d\n"):format(response.status) .. (response.body or ""):sub(1, 2000)
end
