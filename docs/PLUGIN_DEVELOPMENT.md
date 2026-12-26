# Plugin Development Guide

IGDS loads plugins strictly on an opt-in basis. Place your plugin file in `plugins/` and list it under `trusted_plugins` in `config.json` with `"enable_plugins": true`.

See `plugins/examples/example_plugin.py` for a complete minimal example. Every plugin must subclass `adapters.base.ToolAdapter` and implement:
1. `tool_id`, `name`, `executable`, `category`, `supported_modes`
2. `build_command(target, mode=..., env_kind=...) -> list[str]` (no shell strings!)
3. `parse_output(result, project=..., target=..., scan_type=...) -> list[dict]`
