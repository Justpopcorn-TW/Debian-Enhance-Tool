-- Automatically select the highest-capability DAC when devices are plugged/unplugged
-- and lock PipeWire's clock rate to the active DAC's maximum supported sample rate.

local log = Log.open_topic("s-auto-max-dac")

local format_depth_rank = {
  F64LE = 64, F64BE = 64,
  F32LE = 32, F32BE = 32,
  S32LE = 32, S32BE = 32,
  S24_32LE = 28, S24_32BE = 28,
  S24LE = 24, S24BE = 24,
  S20LE = 20, S20BE = 20,
  S18LE = 18, S18BE = 18,
  S16LE = 16, S16BE = 16,
  U8 = 8,
}

local last_auto_selected_sink = nil
local pending_rescan = false

local om = ObjectManager {
  Interest {
    type = "node",
    Constraint { "media.class", "=", "Audio/Sink", type = "pw-global" },
  },
  Interest {
    type = "metadata",
    Constraint { "metadata.name", "c", "settings", "default", type = "pw-global" },
  },
}

local function get_node_max_caps(node)
  local max_rate = 0
  local max_depth = 0
  local best_format = "unknown"

  for pod in node:iterate_params("EnumFormat") do
    local p = pod:parse()
    if p and p.properties and p.properties.mediaType == "audio" and p.properties.mediaSubtype == "raw" then
      local r = p.properties.rate
      if type(r) == "number" then
        if r > max_rate then max_rate = r end
      elseif type(r) == "table" then
        for _, val in ipairs(r) do
          if type(val) == "number" and val > max_rate then
            max_rate = val
          end
        end
      end

      local f = p.properties.format
      if type(f) == "string" then
        local rank = format_depth_rank[f] or 0
        if rank > max_depth then
          max_depth = rank
          best_format = f
        end
      elseif type(f) == "table" then
        for _, val in ipairs(f) do
          if type(val) == "string" then
            local rank = format_depth_rank[val] or 0
            if rank > max_depth then
              max_depth = rank
              best_format = val
            end
          end
        end
      end
    end
  end

  local props = node.properties or {}
  local name = props["node.name"] or ""
  local bus = props["device.bus"] or ""
  local is_usb = (bus == "usb") or (name:find("usb") ~= nil)

  -- Score: prioritize external USB DACs first, then highest sample rate, then bit depth
  local score = (is_usb and 10000000 or 0) + max_rate + (max_depth * 10)

  return {
    node = node,
    name = name,
    desc = props["node.description"] or name,
    max_rate = max_rate,
    max_depth = max_depth,
    best_format = best_format,
    is_usb = is_usb,
    score = score,
  }
end

local function apply_rate_for_sink(sink_name)
  if not sink_name or sink_name == "" then
    return
  end

  local settings_meta = om:lookup {
    type = "metadata",
    Constraint { "metadata.name", "=", "settings", type = "pw-global" },
  }
  if not settings_meta then
    return
  end

  for node in om:iterate { type = "node" } do
    local props = node.properties or {}
    if props["node.name"] == sink_name then
      local caps = get_node_max_caps(node)
      if caps.max_rate > 0 then
        local rate_str = tostring(caps.max_rate)
        log:notice(string.format(
          "Selected DAC: %s (%s) [max rate=%s Hz, best format=%s]",
          caps.desc, caps.name, rate_str, caps.best_format
        ))
        -- For bit-perfect dynamic switching, keep clock.rate at its 48000 base
        -- (so clock.quantum isn't scaled down at 44.1/48kHz) and let PipeWire
        -- switch dynamically via default.clock.allowed-rates.
        -- Uncomment both lines below only if you want to force upsampling to max rate:
        -- settings_meta:set(0, "clock.rate", "Spa:Int", rate_str)
        -- settings_meta:set(0, "clock.force-rate", "Spa:Int", rate_str)
      end
      return
    end
  end
end

local function select_best_dac_and_apply_rate()
  local best_caps = nil

  for node in om:iterate { type = "node" } do
    local caps = get_node_max_caps(node)
    if caps.max_rate > 0 then
      if not best_caps or caps.score > best_caps.score then
        best_caps = caps
      end
    end
  end

  if not best_caps then
    return
  end

  local default_meta = om:lookup {
    type = "metadata",
    Constraint { "metadata.name", "=", "default", type = "pw-global" },
  }
  if default_meta then
    local json_val = Json.Object { ["name"] = best_caps.name }:to_string()
    last_auto_selected_sink = best_caps.name
    default_meta:set(0, "default.configured.audio.sink", "Spa:String:JSON", json_val)
    default_meta:set(0, "default.audio.sink", "Spa:String:JSON", json_val)
  end

  apply_rate_for_sink(best_caps.name)
end

local function schedule_rescan()
  if pending_rescan then
    return
  end
  pending_rescan = true
  Core.timeout_add(150, function()
    pending_rescan = false
    select_best_dac_and_apply_rate()
    return false
  end)
end

om:connect("object-added", function(_, obj)
  if obj["bound-id"] and obj.properties and obj.properties["media.class"] == "Audio/Sink" then
    obj:connect("params-changed", function(_, param_name)
      if param_name == "EnumFormat" then
        schedule_rescan()
      end
    end)
    schedule_rescan()
  elseif obj.properties and obj.properties["metadata.name"] == "default" then
    obj:connect("changed", function(m, subject, key, type, value)
      if subject == 0 and (key == "default.audio.sink" or key == "default.configured.audio.sink") and value then
        local parsed = Json.Raw(value)
        if parsed and parsed:is_object() then
          local sink_name = parsed:parse().name
          if sink_name and sink_name ~= "" then
            apply_rate_for_sink(sink_name)
          end
        end
      end
    end)
  end
end)

om:connect("object-removed", function(_, obj)
  if obj.properties and obj.properties["media.class"] == "Audio/Sink" then
    schedule_rescan()
  end
end)

om:connect("installed", function()
  schedule_rescan()
end)

om:activate()
