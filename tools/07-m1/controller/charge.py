"""Offline evidence for the pinned waffle charger and USB modules. No loader."""
from collections import defaultdict
import hashlib
import json
from pathlib import Path
import re

if __package__:
    from .modules import command, path_to, require
else:
    from modules import command, path_to, require

CHARGER = 'oplus_chg_v2'
CONTROLLER = 'dwc3_msm'
SWITCH = 'wcd_usbss_i2c'
FW = 'oplus_bsp_fw_update'


def closure(graph, roots):
    seen = set()
    pending = list(roots)
    while pending:
        name = pending.pop()
        if name not in seen:
            require(name in graph, 'unknown node ' + name)
            seen.add(name)
            pending.extend(graph[name])
    return seen


def imports_and_exports(text):
    strong, weak, exported = set(), set(), set()
    for line in text.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[0] == 'U':
            strong.add(parts[1])
        elif len(parts) == 2 and parts[0] in ('w', 'v'):
            weak.add(parts[1])
        elif len(parts) == 3 and parts[2].startswith('__ksymtab_'):
            exported.add(parts[2].removeprefix('__ksymtab_'))
    return strong, weak, exported


def providers(symbols):
    owners = defaultdict(set)
    for name, (_, _, exports) in symbols.items():
        for symbol in exports:
            owners[symbol].add(name)
    edges = {name: defaultdict(set) for name in symbols}
    for name, (strong, _, _) in symbols.items():
        for symbol in strong & owners.keys():
            require(len(owners[symbol]) == 1, 'ambiguous provider ' + symbol)
            provider, = owners[symbol]
            edges[name][provider].add(symbol)
    return edges


def evaluate(files, usb):
    symbols, declared = {}, {}
    for f in files:
        symbols[f.stem] = imports_and_exports(command('nm', str(f)))
        deps = command('modinfo', '-F', 'depends', str(f)).strip()
        declared[f.stem] = {name.replace('-', '_') for name in deps.split(',') if name}
    graph = providers(symbols)
    require(all(set(graph[k]) <= declared[k] for k in graph), 'unlisted provider')
    path = path_to(graph, CONTROLLER, CHARGER)
    require(path == [CONTROLLER, SWITCH, CHARGER], 'strong provider path changed')
    evidence = [{'consumer': a, 'provider': b, 'required_symbols': sorted(graph[a][b])}
                for a, b in zip(path, path[1:])]
    require('request_firmware_select' in symbols[CHARGER][1] & symbols[FW][2], 'weak binding changed')
    roots = set(usb['usb_roots'])
    require(CONTROLLER in roots and 'phy_msm_ssusb_qmp' in roots, 'USB baseline')
    cases = {}
    for key, selected in [('wrapper_only', {CONTROLLER}),
                          ('usb2_model', roots - {'phy_msm_ssusb_qmp'}),
                          ('usb3_model', roots)]:
        hard = closure(graph, selected)
        normal = closure(declared, selected)
        require(CHARGER in hard and hard <= normal, 'dependency changed')
        if key == 'usb3_model':
            require(normal == set(usb['vendor_usb_set']), 'USB dependency mismatch')
        cases[key] = dict(roots=sorted(selected), strong_provider_count=len(hard),
                          declared_count=len(normal), declared_only=sorted(normal - hard),
                          charger_required=CHARGER in hard, load_permitted=False)
    return dict(cases=cases, strong_links=evidence, weak_charger_import='request_firmware_select',
                usb2_runtime_support_verified=False, persistent_write_free_verified=False)


def extract_edges(text):
    """Preserve code references separately from branch targets and indirect calls."""
    direct, address, indirect = defaultdict(set), defaultdict(set), set()
    owner = None
    for line in text.splitlines():
        match = re.match(r'^[0-9a-f]+ <([^>]+)>:', line)
        if match:
            owner = match[1]
            continue
        if not owner:
            continue
        branch = re.search(r'\sbl\s+[0-9a-f]+ <(\w+)>', line)
        call = re.search(r'R_AARCH64_(?:CALL26|JUMP26)\s+(\w+)', line)
        ref = re.search(r'R_AARCH64_ADD_ABS_LO12_NC\s+(\S+)', line)
        if branch or call:
            direct[owner].add((branch or call)[1])
        if ref:
            address[owner].add(ref[1])
        if re.search(r'\bblr\s+x\d+', line):
            indirect.add(owner)
    return direct, address, indirect


def pointer_table(text):
    table = {}
    section = None
    for line in text.splitlines():
        if line.startswith('Relocation section '):
            section = line.split("'")[1].removeprefix('.rela')
        fields = line.split()
        if len(fields) == 7 and fields[2] == 'R_AARCH64_ABS64' and fields[5] == '+':
            key = (section, int(fields[0], 16))
            require(key not in table, 'duplicate callback slot')
            table[key] = (fields[4], int(fields[6], 16))
    return table


def work_evidence(text, callback_offset):
    # The same local function names occur twice. Follow the exact relocation
    # from the subscription to the instance that queues the backup work.
    blocks = defaultdict(dict)
    for match in re.finditer(r'^([a-f0-9]+) <(\w+)>:\n((?:[^\n]+\n)*)', text, re.M):
        blocks[match[2]][int(match[1], 16)] = match[3]
    require(len(blocks['oplus_mms_wired_init_work']) == 1, 'ambiguous wired init')
    init_work = next(iter(blocks['oplus_mms_wired_init_work'].values()))
    subscribers = [body for addr, body in blocks['oplus_wired_subscribe_comm_topic'].items()
                   if re.search(r'R_AARCH64_ADD_ABS_LO12_NC\s+\.text\+0x%x\b' % addr, init_work)]
    require(len(subscribers) == 1, 'ambiguous wired subscription')
    candidates = []
    for offset, body in blocks['oplus_wired_comm_subs_callback'].items():
        needle = r'R_AARCH64_ADD_ABS_LO12_NC\s+\.text\+0x%x\b' % offset
        matching = [sub for sub in subscribers
                    if re.search(needle, sub) and 'R_AARCH64_CALL26\toplus_mms_subscribe' in sub]
        if matching and 'R_AARCH64_CALL26\tqueue_work_on' in body:
            candidates.append(body)
    require(len(candidates) == 1, 'ambiguous backup work dispatch')
    require(len(blocks['oplus_mms_wired_probe']) == 1, 'ambiguous wired probe')
    probe = next(iter(blocks['oplus_mms_wired_probe'].values()))
    # Match this build's work_struct field layout, not a general ABI.
    store = re.search(r'R_AARCH64_ADD_ABS_LO12_NC\s+\.text\+0x%x\n'
                      r'[^\n]*\bstr\s+x8, \[x19, #(\d+)\]' % callback_offset, probe)
    queue = re.search(r'\badd\s+x2, x19, #(0x[0-9a-f]+)\n(?:[^\n]*\n){0,5}'
                      r'\s*[a-f0-9]+: R_AARCH64_CALL26\s+queue_work_on', candidates[0])
    require(store and queue and int(store[1]) == int(queue[1], 16) + 24, 'backup work field mismatch')
    return dict(subscriber='oplus_wired_subscribe_comm_topic', callback='oplus_wired_comm_subs_callback',
                enqueue='queue_work_on', work='oplus_back_ui_soc_work',
                evidence='subscription relocation and matching work field layout',
                event_observed=False)


def trace(driver):
    # This layout belongs only to the pinned ARM64 module. Validate records and
    # their relocations before reporting any possible callback connections.
    disassembly = command('objdump', '-dr', str(driver))
    direct, address, indirect = extract_edges(disassembly)
    table = pointer_table(command('readelf', '-Wr', str(driver)))
    sections = {int(i): s for i, s in re.findall(r'\[\s*(\d+)\]\s+(\S+)', command('readelf', '-WS', str(driver)))}
    locations = defaultdict(list)
    for line in command('readelf', '-Ws', str(driver)).splitlines():
        row = line.split()
        if len(row) == 8 and row[6].isdigit() and row[3] in ('FUNC', 'OBJECT'):
            locations[row[7]].append((sections[int(row[6])], int(row[1], 16), int(row[2])))
    def symbol(name, section):
        found = [r for r in locations[name] if r[0] == section]
        require(len(found) == 1 and found[0][2] > 0, 'unknown symbol ' + name)
        return found[0][1:]

    def points(owner, target, section):
        offset, _ = symbol(target, section)
        require(f'{section}+0x{offset:x}' in address[owner], 'missing reference ' + target)

    require('__oplus_chg_module_start' in address['oplus_chg_modules_init'], 'no charger table')
    registered = {}
    for stem in ('oplus_mms_wired', 'oplus_virtual_buck', 'oplus_vooc'):
        descriptor, length = symbol(stem + '_module', '.oplus_chg_module.data')
        init, _ = symbol(stem + '_init', '.init.text')
        obj, _ = symbol(stem + '_driver', '.data')
        probe, _ = symbol(stem + '_probe', '.text')
        require(length == 32 and table.get(('.oplus_chg_module.data', descriptor + 16)) == ('.init.text', init),
                'charger initializer mismatch')
        points(stem + '_init', stem + '_driver', '.data')
        require('__platform_driver_register' in direct[stem + '_init'] and
                table.get(('.data', obj)) == ('.text', probe), 'driver probe mismatch')
        registered[stem + '_init'] = stem + '_probe'

    references = {
        'oplus_mms_wired_probe': ['oplus_mms_wired_init_work', 'oplus_back_ui_soc_work'],
        'oplus_virtual_buck_probe': ['oplus_chg_vb_get_func'],
        'oplus_chg_vb_get_func': ['oplus_chg_vb_backup_soc'],
        'oplus_vooc_probe': ['oplus_vooc_init_work', 'oplus_vooc_fw_update_work'],
    }
    for caller, targets in references.items():
        for target in targets:
            points(caller, target, '.text')
    checks = {
        'init_module': ['oplus_chg_modules_init'],
        'oplus_mms_wired_probe': ['queue_delayed_work_on'],
        'oplus_mms_wired_init_work': ['oplus_mms_wait_topic'],
        'oplus_back_ui_soc_work': ['oplus_wired_backup_soc'],
        'oplus_wired_backup_soc': ['oplus_chg_ic_debug_get_func'],
        'oplus_virtual_buck_probe': ['devm_nvmem_cell_get', 'devm_oplus_chg_ic_register'],
        'oplus_chg_vb_backup_soc': ['nvmem_cell_write'],
        'oplus_vooc_probe': ['queue_delayed_work_on'],
        'oplus_vooc_init_work': ['oplus_vooc_fw_update_work_init'],
        'oplus_vooc_fw_update_work_init': ['queue_delayed_work_on'],
        'oplus_vooc_fw_update_work': ['oplus_vooc_fw_check_then_recover'],
        'oplus_vooc_fw_check_then_recover': ['oplus_chg_ic_debug_get_func'],
        'wireless_fw_update_store': ['wireless_fw_update'],
        'wireless_fw_force_update_store': ['wireless_fw_update'],
        'wireless_fw_update': ['firmware_request_nowarn'],
    }
    for owner, targets in checks.items():
        require(set(targets) <= direct[owner], 'missing direct call in ' + owner)
    unresolved = {'oplus_chg_modules_init', 'oplus_wired_backup_soc', 'oplus_vooc_fw_check_then_recover'}
    require(unresolved <= indirect, 'indirect dispatch changed')
    offset, _ = symbol('oplus_back_ui_soc_work', '.text')
    return dict(backup_work=work_evidence(disassembly, offset),
                module_sha256=hashlib.sha256(driver.read_bytes()).hexdigest(),
                platform_descriptors=registered, direct_calls=checks, address_references=references,
                selected_indirect_calls=sorted(unresolved), runtime_dispatch_verified=False)


if __name__ == '__main__':
    folder = Path('/input')
    result = evaluate(sorted(folder.glob('*.ko')), json.loads(Path('/record/usb.json').read_text()))
    result['charger'] = trace(folder / (CHARGER + '.ko'))
    print(json.dumps(result, sort_keys=True, indent=2))
