# SPDX-License-Identifier: AGPL-3.0-only
"""Apply the timing fix to the pinned disposable driver source before Kbuild."""
from pathlib import Path
from shutil import copyfile

from device import require


def once(source, old, new):
    require(source.count(old) == 1, "unexpected DSI source")
    return source.replace(old, new)


def apply(folder, header):
    display, panel, api = [folder / name for name in ("dsi_display.c", "dsi_panel.c", "dsi_panel.h")]
    source = once(display.read_text(), "\t\tint topology_override = NO_OVERRIDE;\n", "")
    source = once(source, """		if (display->cmdline_timing == display_mode.mode_idx) {
			topology_override = display->cmdline_topology;
			is_preferred = true;
		}

		rc = dsi_panel_get_mode(display->panel, mode_idx,
						&display_mode,
						topology_override);""", """		rc = dsi_panel_get_mode(display->panel, mode_idx,
						&display_mode, display->cmdline_topology,
						display->cmdline_timing, &is_preferred);""")
    signature = "int topology_override, int requested_timing, bool *preferred)"
    declaration = api.read_text()
    start = declaration.index("int dsi_panel_get_mode(")
    old = declaration[start:declaration.index(";", start)]
    declaration = once(declaration, old, once(old, "int topology_override)", signature))
    body = once(panel.read_text(), "int topology_override)\n{\n\tstruct device_node *timings_np, *child_np;",
                signature+"\n{\n\tstruct device_node *timings_np, *child_np;")
    body = once(body, "int dsi_panel_get_mode(", '#include "panel_timing.h"\n\nint dsi_panel_get_mode(')
    body = once(body, "\t\t\tmode->mode_idx = index;\n", """			mode->mode_idx = index;

		*preferred = velox_panel_timing(requested_timing, mode->mode_idx,
						&topology_override);
""")
    require(body.index('utils->read_u32(utils->data, "cell-index", &mode->mode_idx)') <
            body.index("*preferred = velox_panel_timing") <
            body.index("rc = dsi_panel_parse_topology(prv_info, utils,"), "incorrect timing order")
    copyfile(header, folder / "panel_timing.h")
    display.write_text(source)
    api.write_text(declaration)
    panel.write_text(body)


if __name__ == "__main__":
    apply(Path("msm/dsi"), Path("/project/platform/oneplus12/ram/panel_timing.h"))
