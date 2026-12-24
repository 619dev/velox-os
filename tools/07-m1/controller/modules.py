"""Read module metadata and ARM64 call relocations. Never load or execute a driver."""
from collections import deque
import json
from pathlib import Path
import re
import subprocess

ACCESS = re.compile(r'(?:.*nvmem.*|.*firmware.*|.*blkdev.*|bdev_.*|.*submit_bio.*|'
                    r'filp_open|kernel_read|kernel_write|vfs_write|vfs_fsync|scsi_execute.*|'
                    r'pmic_glink_write|regmap_(?:bulk_)?write)')
PROBE = {'devm_clk_get', 'devm_regulator_get', 'devm_usb_get_phy_by_node',
         'usb_get_repeater_by_phandle', 'usb_role_switch_register', 'extcon_register_notifier'}


def require(test, message):
    if not test:
        raise ValueError(message)


def command(*args):
    return subprocess.check_output(args, text=True, errors='replace')


def path_to(graph, start, end):
    pending = deque([[start]])
    seen = set()
    while pending:
        path = pending.popleft()
        node = path[-1]
        if node == end:
            return path
        if node not in seen:
            seen.add(node)
            pending.extend(path + [dep] for dep in sorted(graph[node]))
    return []


def calls(text):
    caller = None
    for line in text.splitlines():
        match = re.match(r'^[0-9a-f]+ <([^>]+)>:', line)
        if match:
            caller = match[1]
        target = re.search(r'R_AARCH64_(?:CALL26|JUMP26)\s+(\w+)', line)
        if target and caller:
            yield caller, target[1]


# Selected relocations demonstrate references, not execution or branch conditions.
USB2_CALLS = {
    'dwc3_msm': {
        'dwc3_otg_start_peripheral': ['usb_role_switch_set_role', 'wcd_usbss_switch_update'],
        'dwc3_msm_vbus_notifier': ['wcd_usbss_dpdm_switch_update'],
        'dwc3_otg_sm_work': ['wcd_usbss_dpdm_switch_update'],
    },
    'wcd_usbss_i2c': {
        'wcd_usbss_probe': ['register_chg_glink_notifier', 'register_ucsi_glink_notifier'],
        'wcd_usbss_switch_update': ['wcd_usbss_dpdm_switch_update'],
        'wcd_usbss_sdam_notifier_handler': ['nvmem_cell_read'],
    },
    'ucsi_glink': {
        'ucsi_probe': ['pmic_glink_register_client'],
        'ucsi_qti_read': ['pmic_glink_write'],
        'ucsi_qti_glink_write': ['pmic_glink_write'],
    },
    'phy_msm_snps_eusb2': {
        'msm_eusb2_phy_vbus_draw_work': ['power_supply_get_by_name', 'power_supply_set_property'],
        'msm_eusb2_phy_power': ['regulator_enable'],
    },
    'repeater_qti_pmic_eusb2': {'eusb2_repeater_power': ['regulator_enable']},
}


def audit(folder, baseline, spec):
    files = sorted(folder.glob('*.ko'))
    names = {f.stem for f in files}
    require(names == set(baseline['vendor_usb_set']) | set(spec['additional_vendor_modules']), 'unexpected driver set')
    graph, imports, registrations, sites, init, probe = {}, {}, {}, {}, [], set()
    soft, usb2 = {}, {}
    for f in files:
        name = f.stem
        fields = {}
        for item in command('modinfo', '-0', str(f)).split('\0'):
            key, sep, val = item.partition('=')
            if sep:
                fields.setdefault(key, []).append(val.strip())
        require(fields['name'] == [name] and fields['vermagic'][0].split()[0] == baseline['kernel'],
                'module identity ' + name)
        if 'softdep' in fields:
            soft[name] = fields['softdep']
        graph[name] = {n.replace('-', '_') for n in fields['depends'][0].split(',') if n}
        require(graph[name] <= names, 'unresolved dependency ' + name)
        if name in spec['compatible']:
            alias = 'of:N*T*C' + spec['compatible'][name]
            require(alias in fields['alias'], 'missing OF match ' + name)
        symbols = command('nm', str(f)).splitlines()
        if any(s.endswith(' T init_module') for s in symbols):
            init.append(name)
        external = {s.split()[-1] for s in symbols if re.match(r'^\s+[Uw]\s+', s)}
        hits = sorted(sym for sym in external if ACCESS.fullmatch(sym))
        if hits:
            imports[name] = hits
        if hits or name in spec['compatible'] or name in USB2_CALLS:
            for caller, callee in calls(command('objdump', '-dr', str(f))):
                if callee in USB2_CALLS.get(name, {}).get(caller, []):
                    usb2.setdefault(name, {}).setdefault(caller, set()).add(callee)
                if caller == 'init_module' and name in spec['compatible']:
                    registrations.setdefault(name, set()).add(callee)
                if name == 'dwc3_msm' and caller == 'dwc3_msm_probe' and callee in PROBE:
                    probe.add(callee)
                if callee in hits and not callee.startswith('regmap_'):
                    sites.setdefault(name, {}).setdefault(callee, set()).add(caller)
    selected = {name: {fn: sorted(edges) for fn, edges in funcs.items()} for name, funcs in usb2.items()}
    require(selected == USB2_CALLS, 'USB2 call sites changed')
    charger = {name: path_to(graph, name, 'oplus_chg_v2') for name in USB2_CALLS}
    require({k for k, v in charger.items() if v} == {'dwc3_msm', 'wcd_usbss_i2c'},
            'USB2 charger dependencies changed')
    require(probe == PROBE, 'controller probe changed')
    for name in spec['compatible']:
        registration = 'i2c_register_driver' if name == 'wcd_usbss_i2c' else '__platform_driver_register'
        require(registration in registrations[name], 'missing registration ' + name)
    require('oplus_chg_vb_backup_soc' in sites['oplus_chg_v2']['nvmem_cell_write'], 'write site changed')
    paths = {name: path_to(graph, 'dwc3_msm', name) for name in ('oplus_chg_v2', 'oplus_bsp_fw_update')}
    require(all(paths.values()), 'driver dependency chain changed')
    unresolved = {token.replace('-', '_') for lines in soft.values() for line in lines
                  for token in line.split() if token not in ('pre:', 'post:')} - names
    return dict(usb2_selected_calls=selected, usb2_declared_charger_paths=charger,
                soft_dependencies=soft, soft_dependencies_outside_set=sorted(unresolved),
                modules=len(files), init_symbol_count=len(init),
                controller_init={k: sorted(v) for k, v in registrations.items()},
                controller_probe_calls=sorted(probe), dependency_paths=paths,
                selected_imports=imports, selected_callers={k: {s: sorted(func) for s, func in v.items()}
                                                           for k, v in sites.items()},
                load_permitted=False, reason='NVMEM write and firmware paths require review',
                execution_observed=False)


if __name__ == '__main__':
    print(json.dumps(audit(Path('/input'), json.loads(Path('/record/usb.json').read_text()),
                           json.loads(Path('/board/usb-lab.json').read_text())), sort_keys=True, indent=2))
