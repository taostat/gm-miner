-- Models Envoy's response header map and the stream's dynamic metadata for
-- `envoy_on_response`. `input_access_metadata` is the `gm.access_log` table
-- the request path recorded, or nil when the request never set it.
local methods = {}
function methods:get(name) return rawget(self, name:lower()) end
function methods:remove(name) rawset(self, name:lower(), nil) end
local collected = {}
for _, pair in ipairs(input_response_header_list) do
  collected[pair[1]:lower()] = pair[2]
end
output_headers = collected
local headers = setmetatable(collected, {__index = methods})
local metadata_api = {}
function metadata_api:get(namespace)
  if namespace == "gm.access_log" then return input_access_metadata end
  return nil
end
local stream = {}
function stream:dynamicMetadata() return metadata_api end
local handle = {}
function handle:headers() return headers end
function handle:streamInfo() return stream end
function handle:body() error("response bodies must pass through unread") end
envoy_on_response(handle)
