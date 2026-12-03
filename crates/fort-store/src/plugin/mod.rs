//! Plugin storage (`ext_<plugin>_*` tables, design/15 §2.6, ARC-015). Reserved for v0.x and
//! empty in v0: there is no `PluginRepo` and no plugin statement path yet (R66). When the plugin
//! host lands, this module is the only place allowed to run linted, prepared plugin statements
//! (the single ARC-010 exception).
