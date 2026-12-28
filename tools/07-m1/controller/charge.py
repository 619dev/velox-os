"""Offline evidence for the pinned waffle charger and USB modules. No loader."""
from collections import defaultdict
from functools import lru_cache
import hashlib
import json
from pathlib import Path
import re
import struct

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


def body_at(code, address, name):
    # Several charging implementations share local symbol names.
    marker = f'{address:016x} <{name}>:'
    require(code.count(marker) == 1, 'missing function ' + marker)
    return ' '.join(code.split(marker, 1)[1].split('\n\n', 1)[0].split())


@lru_cache(maxsize=1)
def _function_offsets(text):
    """Index one objdump listing for the hundreds of per-function checks."""
    offsets = defaultdict(list)
    for header in re.finditer(r'^[0-9a-f]+ <([^\n]+)>:\n', text, re.M):
        offsets[header[1]].append(header.end())
    return offsets


def function_body(text, name):
    offsets = _function_offsets(text).get(name, ())
    require(len(offsets) == 1, 'ambiguous function ' + name)
    block = re.compile(r'(?:[^\n]+\n)*').match(text, offsets[0])
    return ' '.join(block[0].split())


def check_sequence(body, *tokens):
    pos = 0
    for token in tokens:
        index = body.find(token, pos)
        require(index >= 0, 'missing or reordered instruction ' + token)
        pos = index + len(token)


def reset_checks(body):
    """Match the error exits in this build, without assuming a hardware reset value."""
    reads = body.count('CALL26 regmap_read ')
    zero_exits = len(re.findall(r'CALL26 regmap_read [0-9a-f]+: [0-9a-f]+ cbnz w0, 4b04 ', body))
    updates = body.count('CALL26 regmap_update_bits_base ')
    require((reads, zero_exits, updates) == (12, 11, 3), 'reset check sites changed')
    check_sequence(body, '4b04: 2a1f03f3 mov w19, wzr ', '4b3c: 2a1303e0 mov w0, w19 ')
    return dict(read_sites=reads, error_branches_to_zero=zero_exits, masked_update_sites=updates)


def switch_trace(code, driver):
    probe = function_body(code, 'wcd_usbss_probe')
    check_sequence(probe, 'CALL26 get_boot_mode ', 'mov w2, w0 ', 'str w2, [x23]',
                   'ldr w8, [x23]', 'cmp w8, #0x3 ', 'b.ne 2f68 ', 'mov w0, wzr ',
                   'mov w1, #0x1 ', 'CALL26 wcd_usbss_switch_update ', '<wcd_usbss_update_reg_init>')
    check_sequence(function_body(code, 'wcd_usbss_switch_update'), 'ands w8, w8, w9 ',
                   'str w8, [x0, #432]', 'b.ne 203c ', '<wcd_usbss_switch_update_defaults>')
    defaults = function_body(code, 'wcd_usbss_switch_update_defaults')
    writes = defaults.count('CALL26 regmap_write ')
    updates = defaults.count('CALL26 regmap_update_bits_base ')
    require((writes, updates) == (3, 9), 'default routine changed')
    status = function_body(code, 'typec_switch_get_status')
    check_sequence(status, 'CALL26 mutex_lock ', 'ldr w9, [x20, #572]', 'ldr w10, [x20, #432]',
                   'CALL26 mutex_unlock ')
    require('regmap_read' not in status, 'status source changed')
    for owner in ('wcd_usbss_check_surge_work_fn', 'wcd_usbss_surge_kthread_fn'):
        require('<wcd_usbss_is_in_reset_state>' in function_body(code, owner), 'missing reset check')
    check_sequence(probe, 'ADD_ABS_LO12_NC wcd_usbss_regmap_config', 'str x8, [x1, #40]',
                   'CALL26 wcd_usbss_regmap_init')
    check_sequence(function_body(code, 'wcd_usbss_volatile_register'), 'wcd_usbss_reg_access',
                   'and w8, w8, #0x3 ', 'cmp w8, #0x1 ', 'cset w0, eq')
    table = pointer_table(command('readelf', '-Wr', str(driver)))
    require(table.get(('.data', 0xe70 + 48)) == ('.text', 0x34), 'WCD volatile callback')
    symbols = command('readelf', '-Ws', str(driver))
    require(re.search(r'0000000000000000\s+1260 OBJECT\s+GLOBAL\s+DEFAULT\s+20 wcd_usbss_reg_access', symbols)
            and re.search(r'0000000000000e70\s+328 OBJECT\s+GLOBAL\s+DEFAULT\s+15 wcd_usbss_regmap_config', symbols),
            'WCD register layout')
    controls = function_body(code, 'wcd_usbss_dpdm_switch_update')
    check_sequence(controls, 'mov w1, #0x403 ', 'CALL26 regmap_update_bits_base',
                   'mov w1, #0x415 ', 'CALL26 regmap_update_bits_base')
    reads = function_body(code, 'wcd_usbss_switch_update')
    access = rodata(driver)
    volatile = []
    for reg in range(0x400, 0x41a):
        require(re.search(r'mov w1, #0x%x .{0,160}?CALL26 regmap_read' % reg, reads),
                'missing WCD register scan')
        if access[reg] & 3 == 1:
            volatile.append(hex(reg))
    require(access[0x403] == access[0x415] == 3, 'DP/DM register classification')
    check_sequence(controls, 'mov w1, #0x403 ', 'mov w2, #0x18 ', 'CALL26 regmap_update_bits_base',
                   'mov w1, #0x415 ', 'mov w2, #0x80 ', 'CALL26 regmap_update_bits_base',
                   'mov w1, #0x415 ', 'mov w2, #0x78 ', 'CALL26 regmap_update_bits_base')
    check_sequence(function_body(code, 'wcd_usbss_get_sbu_switch_orientation'),
                   'mov w1, #0x404 ', 'CALL26 regmap_read ', 'ldr w8, [sp, #4]',
                   'and w8, w8, #0x3 ', 'cmp w8, #0x2 ', 'cmp w8, #0x1 ')
    for address in volatile:
        require(re.search(r'mov w1, #%s .{0,160}?CALL26 regmap_read .{0,450}?mov w1, #%s '
                          r'.{0,100}?CALL26 _printk .{0,50}?mov w8, #0xffff ' %
                          (address, address), reads), 'WCD diagnostic sentinel ' + address)
    return dict(dpdm_update_masks={'0x403': [24], '0x415': [128, 120]},
                sbu_orientation={'address': '0x404', 'mask': 3}, read_error_sentinel=65535,
                scan_volatile_candidates=volatile, dpdm_control_volatile=False,
                route_sensor_identified=False, probe_conditional_boot_mode=3, default_write_sites=writes,
                default_masked_update_sites=updates, status_direct_regmap_read=False,
                reset_check=reset_checks(function_body(code, 'wcd_usbss_is_in_reset_state')),
                power_on_route_verified=False, hardware_readback_verified=False)


def rodata(driver):
    row = re.search(r'\]\s+\.rodata\s+PROGBITS\s+\w+\s+(\w+)\s+(\w+)',
                    command('readelf', '-WS', str(driver)))
    require(row, 'missing read-only section')
    offset, size = (int(x, 16) for x in row.groups())
    data = driver.read_bytes()[offset:offset+size]
    require(len(data) == size, 'short read-only section')
    return data


def jump(data, table, width, index, base):
    pos = table + index * width
    require(width in (1, 2) and index >= 0 and 0 <= pos <= len(data) - width, 'jump table bounds')
    return base + 4 * int.from_bytes(data[pos:pos+width], 'little')


def selector_entry(body, case, target):
    require(re.search(r'\b%x: [0-9a-f]+ adrp x0, .*? %x: R_AARCH64_ADR_PREL_PG_HI21 '
                      r'\.text\+0x%x %x: [0-9a-f]+ add x0, x0, #0x0 %x: '
                      r'R_AARCH64_ADD_ABS_LO12_NC \.text\+0x%x ' %
                      (case, case, target, case+4, case+4, target), body), 'selector target changed')


def dispatch_trace(data, code, symbol):
    # The three selectors use different tables and two different element sizes.
    selectors = [
        ('oplus_chg_ic_debug_get_func', 0x8e20, 2, 0xe42b8, 'ic_auto_debug_oplus_ic_func_buck_'),
        ('oplus_chg_vb_get_func', 0xb0b0, 2, 0x10241c, 'oplus_chg_vb_'),
        ('oplus_chg_8350_buck_get_func', 0xf176, 1, 0x1cb4d8, 'oplus_chg_8350_'),
    ]
    # Wireless methods use a different prefix in the physical driver.
    for key, op in ((235, 'set_wls_icl'), (236, 'get_wls_icl'),
                    (237, 'get_wls_input_curr'), (238, 'get_wls_input_vol')):
        for owner, offset, width, base, prefix in selectors:
            target = ('oplus_chg_' if width == 1 else prefix) + op
            selector_entry(function_body(code, owner), jump(data, offset, width, key, base),
                           symbol(target, '.text')[0])
    require(symbol('oplus_chg_get_wls_icl', '.text') == (0x1d214c, 8), 'wireless ICL stub size')
    check_sequence(function_body(code, 'oplus_chg_get_wls_icl'),
                   '1d214c: 2a1f03e0 mov w0, wzr 1d2150: d65f03c0 ret')
    check_sequence(function_body(code, 'oplus_chg_vb_get_wls_icl'),
                   'str wzr, [sp, #4]', 'str wzr, [x1]', 'mov w1, #0xec ',
                   'mov x1, x19', 'blr x8', 'mov w1, #0xec ', 'blr x8',
                   'ldr w8, [sp, #4]', 'ldr w9, [x19]', 'add w8, w9, w8', 'str w8, [x19]')
    result = {}
    power = ['input_present', 'input_suspend', 'input_is_suspend', 'output_suspend', 'output_is_suspend']
    for key, op in [*enumerate(power, 200), (205, 'set_icl'), (206, 'get_icl'), (211, 'get_input_curr'), (245, 'get_usb_aicl_enhance')]:
        targets = {}
        for owner, offset, width, base, prefix in selectors:
            body = function_body(code, owner)
            check_sequence(body, 'ADD_ABS_LO12_NC .rodata+0x%x ' % offset, ', %x <' % base,
                           'ldrh ' if width == 2 else 'ldrb ', 'lsl #2 ', 'br x')
            target = prefix + op
            selector_entry(body, jump(data, offset, width, key, base), symbol(target, '.text')[0])
            targets[owner] = target
        ident = 'mov w1, #0x%x ' % key
        for prefix in ('oplus_wired_', 'oplus_chg_vb_'):
            if prefix == 'oplus_wired_' and op in power:
                # Query functions exist independently of the replay path.
                if key in (202, 204):
                    continue
                caller = {200: 'oplus_mms_wired_plugin_handler_work', 201: 'oplus_wired_input_enable',
                          203: 'oplus_wired_output_enable'}[key]
                check_sequence(function_body(code, caller), ident, 'CALL26 oplus_chg_ic_debug_get_func', 'blr ')
                continue
            name = 'oplus_wired_get_ibus' if prefix == 'oplus_wired_' and key == 211 else prefix + op
            if prefix == 'oplus_wired_' and key == 245:
                name = 'oplus_wired_is_usb_aicl_enhance'
            body = function_body(code, name)
            if prefix == 'oplus_chg_vb_':
                check_sequence(body, 'mov w2, #0x%x ' % key, 'CALL26 oplus_chg_ic_func_check_support_by_table')
            check_sequence(body, ident, 'CALL26 oplus_chg_ic_debug_get_func', 'blr ')
        check_sequence(function_body(code, targets[selectors[0][0]]), 'ldr x8, [x0, #280]',
                       ident, 'blr x8 ', 'CALL26 oplus_chg_ic_get_overwrite_data', 'blr x')
        result[op] = dict(function_id=key, selectors=targets)
    for fn, base, selector, slot in [('oplus_virtual_buck_probe', 16, selectors[1][0], 224),
                                     ('oplus_sm8350_ic_register', 56, selectors[2][0], 264)]:
        body = function_body(code, fn)
        require(slot - base == 208 and '.text+0x%x ' % symbol(selector, '.text')[0] in body,
                'missing registration reference')
        check_sequence(body, 'add x1, sp, #0x%x ' % base, 'str x9, [sp, #%d]' % slot,
                       'CALL26 devm_oplus_chg_ic_register')
    check_sequence(function_body(code, '__oplus_chg_ic_register'), 'mov x20, x1 ',
                   'ldp x10, x11, [x20, #208]', 'str x10, [x19, #280]')
    return dict(paths=result, selector_field_offset=280, debug_override_possible=True,
                runtime_target_verified=False)


def execution_trace(code):
    """Pinned call sites. The remote PMIC policy is outside these modules."""
    check_sequence(function_body(code, 'oplus_wired_probe'), 'ADD_ABS_LO12_NC .text+0xcb9c ',
                   'mov w1, wzr', 'mov x3, x19', 'CALL26 create_votable', 'str x0, [x19, #4272]')
    check_sequence(function_body(code, 'create_votable'), 'mov x22, x3', 'mov x23, x2',
                   'mov w24, w1', 'stp x22, x23, [x20, #360]', 'str w24, [x20, #292]')
    check_sequence(function_body(code, 'vote'), 'ldr w8, [x19, #292]', 'cmp w8, #0x2 ',
                   'cmp w8, #0x1 ', 'cbnz w8, 5ce8 ', 'mov w13, #0x7fffffff ',
                   'ldrb w15, [x14]', 'cmp w15, #0x1 ', 'b.ne 5e84 ', 'ldr w14, [x14, #4]',
                   'ldr w14, [x15, #4]', 'cmp w13, w14', 'b.le 5e84 ', 'mov w13, w14',
                   'ldr w2, [x8, #4]', 'ldr w8, [x19, #300]', 'cmp w2, w8', 'b.ne 607c ',
                   'b 60e4 ', '607c:', 'ldr x8, [x19, #368]', 'str w2, [x19, #300]',
                   'cbz x8, 60e4 ', 'ldr x1, [x19, #360]', 'and w4, w20, #0x1', 'blr x8')
    check_sequence(function_body(code, 'oplus_wired_icl_vote_callback'), 'tbnz w2, #31, cc2c ',
                   'mov w21, w4', 'mov w20, w2', 'CALL26 mutex_lock', 'cmp w8, #0x4 ',
                   'b.ne cc10 ', 'cmp w8, #0x1 ', 'b.ne cc10 ', 'CALL26 oplus_wired_set_icl_by_vooc',
                   'b cc1c ', 'cc10:', 'and w1, w21, #0x1', 'mov w0, w20',
                   'CALL26 oplus_wired_set_icl ', 'CALL26 mutex_unlock', 'cc2c:', 'mov w20, wzr')
    check_sequence(function_body(code, 'oplus_wired_set_icl'), 'mov w20, w1', 'mov w19, w0',
                   'CALL26 get_eng_version', 'CALL26 oplus_wired_get_chg_type', 'mov w19, #0x7d0 ',
                   'mov w1, #0xcd ', 'and w2, w20, #0x1', 'mov w1, wzr', 'mov w3, w19', 'blr x8',
                   'tbnz w0, #31, 15d478 ', '15d478:', 'b.ge 15d4ec ', '15d488:',
                   'ldrb w8, [x21, #3356]', 'tbnz w8, #0, 15d4d8 ', '15d490:',
                   'ldrb w8, [x21, #2816]', 'cmp w8, #0x1 ', 'b.ne 15d4d8 ',
                   'add x2, x21, #0x820', 'mov w19, w0', 'CALL26 queue_work_on',
                   'mov w0, w19', 'mov w8, #0x1 ', 'strb w8, [x21, #3356]')
    check_sequence(function_body(code, 'oplus_mms_wired_probe'), 'ADD_ABS_LO12_NC .text+0x16aae8 ',
                   'str x8, [x19, #2104]', 'strb wzr, [x19, #3356]')
    check_sequence(function_body(code, 'oplus_wired_icl_done_work'), 'mov w2, #0x19 ',
                   'CALL26 oplus_mms_alloc_msg', 'CALL26 oplus_mms_publish_msg')
    check_sequence(function_body(code, 'oplus_mms_wired_update_icl_status'),
                   'CALL26 oplus_mms_get_drvdata', 'ldrb w8, [x8, #3356]', 'str w8, [x19]')
    check_sequence(function_body(code, 'oplus_chg_vb_set_icl'), 'mov w20, w3', 'mov w21, w2',
                   'mov w22, w1', 'and w1, w22, #0x1', 'and w2, w21, #0x1', 'mul w10, w10, w20',
                   'add w3, w10, w11, asr #5', 'blr x8')
    check_sequence(function_body(code, 'oplus_chg_8350_set_icl'), 'mov w19, w3', 'tbz w1, #0, 1cd0bc ',
                   '<oplus_chg_8350_get_icl>', '1cd0bc:', 'tbz w2, #0, 1cd108 ', 'cmp w10, #0x26 ',
                   '1cd108:', 'mov w1, w19', '<oplus_chg_set_input_current_with_no_aicl>',
                   '1cd5a0:', 'ldr w8, [x21, #672]', '<battery_chg_write>', 'cbnz w0, 1cd8cc ',
                   'CALL26 usleep_range_state', '<qpnp_get_prop_vbus_collapse_status>',
                   'tbnz w0, #0, 1cd830 ', '<qpnp_get_prop_charger_voltage_now>', 'cmp w0, w23',
                   'b.cc 1cd830 ')
    check_sequence(function_body(code, 'oplus_chg_set_input_current_with_no_aicl'), 'cmp w1, #0x0 ',
                   'mov w8, #0x12c ', 'csel w19, w8, w1, eq', 'cmp w11, #0x26 ',
                   'mov w9, #0x16b7 ', 'mov w9, #0x3e8 ', 'mul w9, w19, w9', 'b.ne 1d3768 ',
                   '1d3768:', 'stp w8, w9, [sp, #16]', 'ldr w8, [x0, #672]', '<battery_chg_write>')
    check_sequence(function_body(code, 'qpnp_get_prop_vbus_collapse_status'),
                   'ldr w10, [x19, #668]', 'mov x8, #0xe00000000 ', '<battery_chg_write>',
                   'tbnz w0, #31, 1d3954 ', 'cset w0, ne', '1d3954:', '1d3964:', 'mov w0, wzr')
    check_sequence(function_body(code, 'qpnp_get_prop_charger_voltage_now'), 'cmp w10, #0xc ',
                   'ldr w8, [x19, #668]', '<battery_chg_write>', 'tbnz w0, #31, 1d3a94 ',
                   'ldr x8, [x19, #656]', 'str w0, [x8]', 'LDST32_ABS_LO12_NC .bss+0xc6cc ',
                   '1d3a94:', 'ldr w0, [x8]', 'LDST32_ABS_LO12_NC .bss+0xc6cc ')
    return dict(callback='oplus_wired_icl_vote_callback', vote_object_offset=4272,
                minimum_selection=True, callback_skippable=True, no_aicl_zero_substitute=300,
                request_multiplier=1000, voltage_cache_on_error=True, collapse_zero_on_error=True,
                done_flag_offset=3356, done_work_offset=2080, done_possible_after_error=True,
                effective_limit_verified=False)


def aicl_trace(driver, code):
    strings = command('readelf', '-p', '.rodata.str1.1', str(driver))
    for offset, name in [('caf50', 'oplus,support_epp_11w'), ('88299', 'oplus,usb_aicl_enhance'),
                         ('286e2', 'CHG_FULL_VOTER'), ('9184f', 'USB_ENHANCE_VOTER')]:
        require(re.search(r'\[\s*' + offset + r'\]\s+' + name + r'\s*$', strings, re.M), name)
    check_sequence(function_body(code, 'oplus_chg_parse_custom_dt'), 'mov x20, x0 ', 'mov w24, #0x16b5 ',
                   'add x23, x20, x24 ', 'ADD_ABS_LO12_NC .rodata.str1.1+0x88299 ', 'mov x0, x19 ',
                   'CALL26 of_find_property ', 'cmp x0, #0x0 ', 'cset w8, ne ', 'strb w8, [x23, #1]')
    check_sequence(function_body(code, 'oplus_chg_8350_get_usb_aicl_enhance'),
                   'mov w9, #0x16b6 ', 'ldrb w8, [x8, x9]', 'strb w8, [x1]', 'ret ')
    check_sequence(function_body(code, 'oplus_wired_is_usb_aicl_enhance'),
                   'blr x8', 'tbnz w0, #31, 15d1ec ', 'ldrb w8, [sp, #4]', 'b 15d1f0 ',
                   '15d1ec: ', 'mov w8, wzr', 'and w0, w8, #0x1')
    query = 'CALL26 oplus_wired_is_usb_aicl_enhance'
    check_sequence(function_body(code, 'oplus_wired_plugin_work'), query, 'tbz w0, #0, 8d8c ',
                   'CALL26 rerun_election', query, 'and w1, w0, #0x1', '<oplus_wired_current_set>')
    check_sequence(function_body(code, 'oplus_wired_probe'),
                   'ADD_ABS_LO12_NC .text+0x9378 ', 'str x8, [x19, #2472]')
    # Two workers share a symbol name. Select the one referencing this voter.
    workers = re.findall(r'^0*9378 <oplus_wired_gauge_update_work>:\n((?:[^\n]+\n)*)', code, re.M)
    matches = [' '.join(body.split()) for body in workers if '.rodata.str1.1+0x9184f' in body]
    require(len(matches) == 1, 'ambiguous AICL voter')
    check_sequence(matches[0], 'mov x19, x0 ', query, 'tbz w0, #0, 9794 ',
                   'ldr w8, [x19, #2088]', 'cmp w8, #0x3 ', 'b.ne 9794 ',
                   'ldr x0, [x19, #1840]', 'ADD_ABS_LO12_NC .rodata.str1.1+0x286e2 ', 'CALL26 get_client_vote',
                   'cmp w0, #0x1 ', 'b.lt 9794 ', 'ldr x0, [x19, #1824]',
                   'ADD_ABS_LO12_NC .rodata.str1.1+0x9184f ', 'mov w2, #0x1 ', 'mov w3, #0x1f4 ',
                   'mov w4, #0x1 ', 'b 97b4 ', '9794:', query, 'tbz w0, #0, 97b8 ',
                   'ldr x0, [x19, #1824]', 'ADD_ABS_LO12_NC .rodata.str1.1+0x9184f ',
                   'mov w2, wzr', 'mov w3, wzr', '97b4:', 'CALL26 vote')
    return dict(property='oplus,usb_aicl_enhance', field_offset=0x16b6, voter='USB_ENHANCE_VOTER',
                vote_relative_offset=1824, prerequisite_relative_offset=1840, conditional_value=500, hardware_readback=False, effective_limit_verified=False)


def check_gauge_dispatch(driver, code):
    """Static candidate routes only. The debug resolver may supply a different target."""
    constants = rodata(driver)
    require(constants.startswith(b'oplus,chg_wls\0', 0x5ac8) and not any(constants[0x5b50:0x5c18]),
            'wireless match list')
    check_sequence(function_body(code, '__oplus_mms_register'),
                   'ADD_ABS_LO12_NC .text+0x148fec ', 'str x10, [x22, #1296]',
                   'str x22, [x22, #640]')
    check_sequence(function_body(code, 'oplus_mms_dev_release'),
                   'sub x0, x0, #0x1e8 ', 'CALL26 kfree')
    check_sequence(function_body(code, 'oplus_mms_get_by_name'),
                   'CALL26 class_find_device', 'cbz x0, 147a1c ', 'ldr x0, [x0, #152]',
                   '147a28:', 'add x8, x0, #0x580 ', 'ldxr w9, [x8]',
                   'add w9, w9, #0x1 ', 'stxr w10, w9, [x8]')
    check_sequence(function_body(code, 'oplus_mms_put'),
                   'add x0, x0, #0x1e8 ', 'CALL26 put_device', '148428:',
                   'add x8, x0, #0x580 ', 'ldxr w10, [x8]', 'sub w10, w10, w9',
                   'stxr w11, w10, [x8]', 'b 148414 ')
    require(len(re.findall(r'R_AARCH64_CALL26\s+oplus_mms_get_by_name$', code, re.M)) == 263
            and not re.search(r'R_AARCH64_(?:CALL|JUMP)26\s+oplus_mms_put$', code, re.M),
            'review MMS lookup and put callers')
    strings = command('readelf', '-p', '.rodata.str1.1', str(driver))
    require(re.search(r'\[\s*38565\]\s+gauge\s*$', strings, re.M), 'dual channel topic')
    check_sequence(function_body(code, 'oplus_dual_chan_get_vbat_status'),
                   'ldr x0, [x0, #16]', 'cbnz x0, 4ba54 ',
                   'ADD_ABS_LO12_NC .rodata.str1.1+0x38565 ', 'CALL26 oplus_mms_get_by_name',
                   'str x0, [x19, #16]')
    # work at +0x180, function at +0x198. Subtracting 0x170 addresses gauge +16.
    check_sequence(function_body(code, 'oplus_dual_chan_probe'),
                   '4c1b0:', 'str x22, [x19, #384]', 'ADD_ABS_LO12_NC .text+0x4c64c ',
                   'str x8, [x19, #408]')
    check_sequence(function_body(code, 'oplus_chg_dual_chan_check_work'),
                   'sub x21, x0, #0x170 ', 'ldr x8, [x21]', 'cbnz x8, 4c6a8 ',
                   'ADD_ABS_LO12_NC .rodata.str1.1+0x38565 ', 'CALL26 oplus_mms_get_by_name',
                   'str x0, [x21]', '4c760:', 'sub x21, x19, #0x180 ')
    check_sequence(function_body(code, 'oplus_dual_chan_probe'),
                   '4c24c:', 'str x22, [x19, #792]', 'ADD_ABS_LO12_NC .text+0x4d298 ',
                   '4c2e8:', 'str x19, [x9]', 'LDST64_ABS_LO12_NC .bss+0x3a30 ')
    check_sequence(function_body(code, 'dual_chan_info_show'), 'CALL26 oplus_get_dual_chan_info')
    check_sequence(function_body(code, 'oplus_get_dual_chan_info'),
                   '4b788:', 'LDST64_ABS_LO12_NC .bss+0x3a30 ', 'bl 4ba08 ',
                   '4b7a4:', 'LDST64_ABS_LO12_NC .bss+0x3a30 ')
    check_sequence(function_body(code, 'oplus_chg_dual_chan_track_work'),
                   'sub x24, x19, #0x318 ', '4d4ac:', 'mov x0, x24', 'bl 4ba08 ')
    callbacks = pointer_table(command('readelf', '-Wr', str(driver)))
    # The store callback is at +24 in the attribute removed at e3328.
    require(callbacks.get(('.data', 0x70d8+24)) == ('.text', 0xe3810), 'RX selector attribute')
    check_sequence(body_at(code, 0xe3250, 'devm_oplus_chg_ic_release'),
                   'e3320:', 'ADD_ABS_LO12_NC .data+0x70d8', 'e3328:', 'CALL26 device_remove_file',
                   'e3414:', 'CALL26 device_destroy', 'e346c:', 'CALL26 kfree')
    require([callbacks.get(('.data', off)) for off in (0x37a0, 0x37a8)] ==
            [('.text', 0x4bca0), ('.text', 0x4c4ec)], 'dual channel driver slots')
    check_sequence(function_body(code, 'oplus_dual_chan_init'),
                   'ADD_ABS_LO12_NC .data+0x37a0 ', 'CALL26 __platform_driver_register')
    exit_body = function_body(code, 'oplus_dual_chan_exit')
    check_sequence(exit_body, 'ADD_ABS_LO12_NC .data+0x37a0 ',
                   'CALL26 platform_driver_unregister', 'ret')
    require(exit_body.count('CALL26') == 1 and 'blr ' not in exit_body, 'dual channel exit calls')
    # Only the directly relocated accesses are covered. Computed aliases remain open.
    stores = re.findall(r'^\s*([0-9a-f]+):[^\n]*\bstr\s+[^\n]+\n[^\n]*'
                        r'LDST64_ABS_LO12_NC\s+\.bss\+0x3a30$', code, re.M)
    require(stores == ['4c2e8'], 'dual channel global stores')
    # The topic is registered asynchronously. Its managed release is separate
    # from the two subscriptions and from users of the global owner.
    check_sequence(function_body(code, 'oplus_dual_chan_probe'),
                   'CALL26 devm_kmalloc', '4c180:', 'str x22, [x20, #248]!',
                   'ADD_ABS_LO12_NC .text+0x4c528 ', 'ADD_ABS_LO12_NC .text+0x4d5cc ',
                   'CALL26 oplus_mms_wait_topic', 'ADD_ABS_LO12_NC .text+0x4d6a0 ',
                   'CALL26 oplus_mms_wait_topic', 'mov x2, x20', 'system_wq',
                   '4c2ec:', 'CALL26 queue_delayed_work_on')
    check_sequence(function_body(code, 'oplus_chg_dual_chan_init_work'),
                   'ldr x0, [x21, #-248]!', 'stp xzr, x21, [sp, #8]',
                   'CALL26 devm_oplus_mms_register', 'str x0, [x21, #48]')
    for topic, target, offset in (('common', '4e480', 56), ('vooc', '4e50c', 64)):
        check_sequence(function_body(code, f'oplus_dual_chan_subscribe_{topic}_topic'),
                       f'ADD_ABS_LO12_NC .text+0x{target} ', 'CALL26 oplus_mms_subscribe',
                       f'str x0, [x19, #{offset}]')
    require([callbacks.get(('.data', 0x46e0 + 7*24 + off)) for off in (0, 8, 16)] ==
            [('.text', pc) for pc in (0x71064, 0x71384, 0x715bc)], 'quiet state callbacks')
    check_sequence(function_body(code, 'oplus_chg_wls_rx_sm'),
                   'ldr w8, [x19, #6208]', 'ldr w9, [x19, #6216]', 'cmp w8, #0xb ',
                   'ADD_ABS_LO12_NC oplus_chg_wls_rx_state_handler ', 'ldr x8, [x8, #8]',
                   'ldr w9, [x19, #6212]', 'ldr x8, [x8, #16]', 'blr x8',
                   'ldr x8, [x9, x8]', 'CALL26 __msecs_to_jiffies', 'CALL26 queue_delayed_work_on')
    check_sequence(function_body(code, 'oplus_chg_wls_rx_handle_state_quiet'),
                   'mov w9, #0x1920 ', 'ldrb w1, [x20, #291]', 'ldrb w8, [x20, #290]',
                   'ldrb w8, [x20, #292]', 'bl 776d4 ')
    check_sequence(function_body(code, 'oplus_chg_wls_standard_msg_handler'),
                   'mov w10, #0x1920 ', 'cmp w8, #0xf5 ', 'cmp w8, #0xa5 ',
                   'strb wzr, [x23, #290]', 'strb w8, [x23, #292]',
                   'cmp w8, #0xfe ', 'cmp w8, #0xae ', 'cmp w8, #0x3d ',
                   'strb w9, [x23, #292]', 'cset w8, ', 'strb w8, [x23, #290]',
                   'cmp w8, #0xf6 ', '74790 ', 'cmp w8, #0xa6 ',
                   'strb w8, [x23, #290]', 'strb w8, [x23, #292]')
    check_sequence(function_body(code, 'oplus_chg_wls_mms_update_quiet_mode'),
                   'CALL26 oplus_mms_get_drvdata', 'ldr w8, [x8, #6464]', 'cmp w8, #0x7 ',
                   'cset w8, eq', 'str w8, [x19]')
    # Directly relocated readers only. The error reporter can queue owner work.
    loads = re.findall(r'^\s*([0-9a-f]+):[^\n]*\bldr\s+[^\n]+\n[^\n]*'
                       r'LDST64_ABS_LO12_NC\s+\.bss\+0x3a30$', code, re.M)
    require(loads == '4b674 4b690 4b700 4b740 4b788 4b7a4 4b7f4 4c6c4 4cc7c 4d89c 4d904'.split(),
            'dual channel global readers')
    check_sequence(function_body(code, 'oplus_get_dual_chan_support'),
                   '4b740:', 'ldr x8, [x8]', 'cmp x8, #0x0', 'cset w0, ne', 'ret')
    report = function_body(code, 'oplus_dual_chan_err_report')
    check_sequence(report, '4d89c:', 'ldr x8, [x20]', '4d8b8:', 'str w0, [x8, #1028]',
                   'add x2, x8, #0x318 ', 'CALL26 queue_delayed_work_on', '4d904:', 'ldr x8, [x20]')
    for name in ('oplus_dual_chan_remove', 'oplus_dual_chan_common_subs_callback',
                 'oplus_dual_chan_vooc_subs_callback', 'oplus_dual_chan_err_report'):
        body = function_body(code, name)
        require(not any(token in body for token in ('oplus_mms_unsubscribe', 'synchronize_rcu',
                                                     'get_device', 'put_device')),
                'review dual channel reader lifetime')
    check_sequence(function_body(code, 'oplus_dual_chan_vooc_subs_callback'),
                   '4e5b4:', 'add x2, x19, #0x180 ', 'CALL26 queue_delayed_work_on',
                   '4e5f0:', 'add x0, x19, #0x180 ', 'CALL26 cancel_delayed_work_sync')
    check_sequence(function_body(code, 'oplus_chg_wls_set_quiet_mode'),
                   '778cc:', 'mov w1, #0xae ', 'mov w3, #0x2 ', 'bl 724bc ',
                   '778ec:', 'mov w1, #0xac ', 'mov w3, #0x2 ', 'bl 724bc ')
    check_sequence(function_body(code, 'oplus_chg_wls_send_msg'),
                   '724dc:', 'mov w20, w3', '72660:', 'CALL26 queue_delayed_work_on',
                   'mov w8, #0x3e8 ', 'mul w0, w20, w8', 'CALL26 __msecs_to_jiffies',
                   'CALL26 wait_for_completion_timeout', 'cbnz x8, 726a8 ',
                   'CALL26 cancel_delayed_work_sync', '726a4:', '726a8:', 'str xzr, [x21]',
                   '72790:', 'b 7269c ')
    check_sequence(function_body(code, 'oplus_chg_wls_reset_variables'),
                   '8c63c:', 'mov w9, #0x1a3f ', 'mov w8, #0x1a44 ', 'str wzr, [x0, x9]',
                   'add x8, x0, x8', '8c66c:', 'str xzr, [x8]', 'str xzr, [x0, #6464]')
    # The check worker itself can produce a track report before its sync cancel returns.
    check_sequence(function_body(code, 'oplus_chg_dual_chan_check_work'),
                   '4c6dc:', 'add x2, x8, #0x318 ', 'str w20, [x8, #1028]',
                   '4c6ec:', 'CALL26 queue_delayed_work_on')
    track = function_body(code, 'oplus_chg_dual_chan_track_work')
    check_sequence(track, '4d400:', 'ldr w9, [x19, #236]', 'cbz w9, 4d368 ',
                   '4d43c:', 'ldr w8, [x19, #236]', '4d510:', 'CALL26 oplus_mms_alloc_str_msg', 'cbz x0, 4d54c ',
                   '4d524:', 'CALL26 oplus_mms_publish_msg', 'tbz w0, #31, 4d544 ',
                   'CALL26 kfree', '4d544:', 'str wzr, [x19, #236]')
    require('oplus_mms_unsubscribe' not in track and 'queue_delayed_work_on' not in track,
            'review track cleanup')
    require(not any(name == 'oplus_mms_unsubscribe' or (name, off) == ('.text', 0x147eac)
                    for (section, _), (name, off) in callbacks.items()
                    if section.startswith(('.data', '.rodata'))), 'review unsubscribe callback slots')
    # FE samples the command twice. Only the second sample gates complete().
    check_sequence(function_body(code, 'oplus_chg_wls_standard_msg_handler'),
                   '745b0:', 'ldrb w8, [x24]', 'cmp w8, #0xae ', 'b.ne 745d4 ',
                   '745c8:', 'strb w9, [x23, #292]', '745d0:', 'strb w8, [x23, #290]',
                   'CALL26 mutex_lock', '745e4:', 'ldrb w21, [x24]', 'CALL26 mutex_unlock',
                   'cmp w21, #0xae ', 'b.eq 74b60 ', '74b60:', 'add x0, x19, #0x298 ',
                   'CALL26 cancel_delayed_work_sync', 'add x0, x8, #0x308 ', 'CALL26 complete')
    check_sequence(function_body(code, 'oplus_chg_wls_send_msg_work'),
                   '83500:', 'mov x19, x0', '83670:', 'add x0, x8, #0x70 ', 'CALL26 complete')
    # The quota is consumed before allocation. A rejected report leaves the error word intact.
    check_sequence(track, '4d3c0:', 'sub w8, w0, w8', 'cmp w8, w9', 'b.le 4d3f8 ',
                   '4d3d4:', 'LDST32_ABS_LO12_NC .bss+0x3a3c ', '4d408:', 'cmp w8, #0x9 ',
                   'b.gt 4d368 ', 'add w8, w8, #0x1 ', '4d418:', '4d424:',
                   'LDST32_ABS_LO12_NC .bss+0x3a40 ', '4d43c:', '4d510:')
    # Topic mutexes +104 and +56 differ from the subscription spinlock at +48.
    check_sequence(function_body(code, '__oplus_mms_publish_msg'),
                   '14712c:', 'add x0, x19, #0x68 ', 'CALL26 mutex_lock', 'bl 148c58 ',
                   'CALL26 mutex_unlock', '14714c:', 'add x0, x19, #0x38 ', 'CALL26 mutex_lock')
    check_sequence(function_body(code, 'oplus_mms_msg_work'),
                   'sub x22, x19, #0x120 ', 'CALL26 __rcu_read_unlock', 'bl 148c58 ',
                   'sub x22, x19, #0xe8 ', 'CALL26 mutex_lock', 'CALL26 __list_del_entry_valid',
                   'CALL26 mutex_unlock', 'CALL26 synchronize_rcu', 'CALL26 kfree')
    check_sequence(function_body(code, 'oplus_mms_unsubscribe'),
                   '147ec8:', 'add x0, x20, #0x30 ', 'CALL26 _raw_spin_lock',
                   'add x0, x19, #0x90 ', 'CALL26 __list_del_entry_valid',
                   'CALL26 _raw_spin_unlock', 'CALL26 synchronize_rcu', 'CALL26 kfree')
    # Stack list head, embedded per-subscriber nodes. Unlink follows callback.
    check_sequence(function_body(code, 'oplus_mms_notify_caller'),
                   '148c94:', 'stp x24, x24, [sp, #8]', 'CALL26 __rcu_read_lock',
                   '148cd0:', 'add x22, x26, #0x20 ', 'CALL26 __list_add_valid',
                   '148cf4:', 'add x22, x26, #0x10 ', 'CALL26 __list_add_valid',
                   'CALL26 __rcu_read_unlock', '148f24:', 'blr x8', 'CALL26 __list_del_entry_valid',
                   '148fc4:', 'blr x8', 'CALL26 __list_del_entry_valid')
    # Registration uses x19 = topic + 0x98. The callback work is at +0x1a8.
    check_sequence(function_body(code, '__oplus_mms_register'),
                   '1486e0:', 'mov x19, x22', 'str x21, [x19, #152]!',
                   'ADD_ABS_LO12_NC .text+0x149180 ', 'str x8, [x19, #296]',
                   '1488d4:', 'strb w8, [x22, #1405]', 'CALL26 queue_delayed_work_on',
                   '1488f8:', 'add x2, x19, #0x110 ', 'CALL26 queue_work_on')
    check_sequence(function_body(code, 'oplus_mms_unregister'),
                   '148afc:', 'strb w8, [x19, #1406]', '148b10:', 'CALL26 cancel_work_sync')
    check_sequence(function_body(code, 'p9415_register_msg_callback'),
                   '234bc8:', 'str x1, [x8, #912]', 'str x2, [x8, #904]')
    for name, pc in (('event', '232640'), ('check_ldo_on', '2329ec'), ('check_event', '232c54')):
        check_sequence(function_body(code, 'p9415_' + name + '_work'), pc + ':', 'bl 236d90 ')
    check_sequence(function_body(code, 'p9415_event_process'),
                   '236f8c:', 'ldr x8, [x19, #904]', '236f94:', 'ldr x0, [x19, #912]',
                   '236fb4:', 'blr x8', '23737c:', 'ldr x8, [x19, #904]', 'cbnz x8, 236f94 ')
    check_sequence(function_body(code, 'oplus_chg_wls_driver_remove'),
                   '7b5d4:', 'CALL26 disable_irq', 'CALL26 hrtimer_cancel',
                   '7b6c0:', 'CALL26 destroy_workqueue', 'CALL26 devm_kfree')
    # Matching happens under the waiter mutex. The local list and its
    # callback outlive the global unlink on the successful path.
    waiter = function_body(code, 'oplus_mms_call')
    check_sequence(waiter, 'ADD_ABS_LO12_NC .data+0x9370 ', 'CALL26 mutex_lock',
                   'ADD_ABS_LO12_NC .data+0x93a0 ', '147aa0:', 'b.ne 147ad0 ',
                   'CALL26 mutex_unlock', '147ac0:', 'b 147b48 ',
                   '147acc:', 'b.eq 147aa4 ', 'CALL26 strcmp', 'CALL26 __list_del_entry_valid',
                   'CALL26 __list_add_valid', '147b28:', 'b 147ac4 ', 'CALL26 kfree',
                   '147b48:', 'ldp x8, x1, [x20, #16]', 'blr x8',
                   'CALL26 __list_del_entry_valid', '147b88:', 'b 147b2c ')
    require(not any(sym == 'oplus_mms_put' or (sym == '.text' and off == 0x1483f8)
                    for sym, off in callbacks.values()), 'review MMS put function pointers')
    # The direct branch takes +104 around notify. The queued branch uses
    # +56 for list management and overwrites the enqueue result.
    check_sequence(function_body(code, '__oplus_mms_publish_msg'),
                   '147118:', 'CALL26 oplus_mms_item_update', 'tbz w0, #0, 147250 ',
                   'ldrb w8, [x20, #36]', 'b.ne 14714c ', 'add x0, x19, #0x68 ',
                   'CALL26 mutex_lock', '14713c:', '<oplus_mms_notify_caller>',
                   'CALL26 mutex_unlock', '14714c:', 'add x0, x19, #0x38 ',
                   'CALL26 mutex_lock', '14719c:', 'CALL26 __list_add_valid',
                   'tbz w0, #0, 1471e8 ', '1471d4:', 'CALL26 __list_add_valid',
                   'tbz w0, #0, 1471e8 ', '1471e8:', 'CALL26 synchronize_rcu',
                   '1471f0:', 'CALL26 mutex_unlock',
                   '147220:', 'add x2, x19, #0x120 ', 'CALL26 queue_delayed_work_on',
                   '147234:', 'mov w0, #0x1 ', '147254:', 'CALL26 kfree', 'mov w0, wzr')
    # The getter copies a cache word under +36. The publisher releases
    # its write lock before calling out, so the copy may belong to a later update.
    check_sequence(function_body(code, 'oplus_mms_get_item_data'),
                   '146b80:', 'add x0, x19, #0x24 ', 'CALL26 _raw_read_lock',
                   '146b88:', 'ldr x8, [x19, #96]', '146b90:', 'str x8, [x21]',
                   '146b94:', 'CALL26 _raw_read_unlock')
    check_sequence(function_body(code, 'oplus_mms_notify_caller'),
                   '148da4:', 'add x0, x22, #0x24 ', 'CALL26 _raw_write_lock',
                   '148eb8:', 'strb w8, [x9, #32]', '148ec0:', 'CALL26 _raw_write_unlock',
                   '148f24:', 'blr x8', '148fc4:', 'blr x8')
    check_sequence(function_body(code, 'oplus_virtual_rx_probe'),
                   '12e188:', 'tbnz w0, #31, 12e254 ', '12e1a8:', 'tbnz w0, #31, 12e27c ',
                   '12e220:', 'cbz x0, 12e2ac ', '12e2b4:', 'mov w22, #0xffffffed ',
                   '12e2bc:', 'mov x1, x21', '12e2c0:', 'CALL26 devm_kfree',
                   '12e2c8:', 'str xzr, [x19, #168]', '12e38c:', 'b 12e2b4 ')
    # A gauge callback can synchronously publish to the error topic.
    check_sequence(function_body(code, 'oplus_comm_gauge_subs_callback'),
                   '260c8:', 'tbz w9, #0, 26210 ', '260cc:', '<oplus_comm_adjust_vbat_uv_by_current>')
    check_sequence(function_body(code, 'oplus_comm_adjust_vbat_uv_by_current'),
                   '252cc:', '.rodata.str1.1+0x9a19e', '252d4:', 'CALL26 oplus_mms_get_by_name',
                   '252ec:', 'mov w2, #0x24 ', 'CALL26 oplus_mms_alloc_str_msg',
                   '25304:', 'CALL26 oplus_mms_publish_msg_sync', 'tbz w0, #31, 25330 ',
                   '2531c:', 'CALL26 kfree')
    check_sequence(function_body(code, 'oplus_chg_track_driver_init'),
                   '198498:', '.text+0x1a2c7c', '1984b0:', 'CALL26 oplus_mms_subscribe',
                   '1984b8:', 'str x0, [x19, #24]')
    check_sequence(function_body(code, 'oplus_chg_track_err_subs_callback'),
                   '1a2ca0:', 'cmp w1, #0x1 ', '1a2cc0:', 'cmp w2, #0x24 ',
                   '1a2ccc:', '.rodata+0xdfd8', 'adr x10, 1a2ce4 ', 'ldrb w11, [x9, x8]',
                   'br x10', '1a2e18:', '<oplus_chg_track_upload_phy_cp_info>',
                   '1a2f18:', '<oplus_chg_track_upload_shutdown_vol_info>')
    check_sequence(function_body(code, 'oplus_chg_track_upload_phy_cp_info'),
                   '1a55f8:', 'CALL26 mutex_lock', '1a560c:', 'CALL26 kfree', 'CALL26 kmalloc_trace',
                   '1a563c:', 'mov w1, #0x1a ', 'mov w3, wzr', 'CALL26 oplus_mms_get_item_data',
                   'tbnz w0, #31, 1a573c ', '.rodata.str1.1+0x8f836', 'CALL26 strstr',
                   'add x20, x0, #0xe ', '.rodata.str1.1+0xb15b9', 'CALL26 strstr',
                   'cmp w9, #0x17', 'CALL26 strncpy', '1a5820:', 'CALL26 queue_delayed_work_on',
                   '1a5824:', 'ldr w8, [x22]')
    check_sequence(function_body(code, 'oplus_chg_track_phy_cp_info_trigger_work'),
                   'sub x20, x0, #0x690', 'ldr x0, [x20]', '<oplus_chg_track_upload_trigger_data>',
                   'CALL26 kfree', 'str xzr, [x20]', 'CALL26 mutex_unlock')
    check_sequence(function_body(code, 'oplus_chg_track_upload_shutdown_vol_info'),
                   '1a6688:', 'mov w1, #0x24 ', 'mov w3, wzr', 'CALL26 oplus_mms_get_item_data',
                   'tbnz w0, #31, 1a670c ', 'mov w2, #0x748 ', 'CALL26 kmalloc_trace',
                   'cbz x0, 1a673c ', 'mov w2, #0x73f ', 'CALL26 strncpy',
                   'strb wzr, [x19, #1863]', '<oplus_chg_track_upload_trigger_data>', 'CALL26 kfree')
    check_sequence(function_body(code, 'oplus_chg_track_upload_trigger_data'),
                   '19f09c:', 'CALL26 kmalloc_trace', 'mov w2, #0x748 ', 'CALL26 memcpy',
                   '19f1f8:', 'add x0, x21, #0xc8 ', 'mov w2, #0x73f ', 'CALL26 strncpy',
                   '19f21c:', 'CALL26 kfree', 'CALL26 wait_for_completion_timeout')
    check_sequence(function_body(code, 'oplus_mms_publish_msg_sync'),
                   '147288:', '<__oplus_mms_publish_msg>', 'cbz w0, 1472dc ',
                   '147294:', 'CALL26 kfree', 'mov w0, wzr', '1472d8:', 'mov w0, #0xffffffea ')
    # String data is borrowed from the allocated message, not an inline cache copy.
    check_sequence(function_body(code, 'oplus_mms_alloc_str_msg'),
                   '146fd4:', 'mov w8, #0x2 ', 'str w8, [x0, #32]',
                   '147000:', 'add x0, x0, #0x25 ', 'mov w1, #0x400 ', 'CALL26 vsnprintf')
    check_sequence(function_body(code, 'oplus_mms_notify_caller'),
                   '148dac:', 'ldr w8, [x19, #32]', 'cmp w8, #0x1 ',
                   'add x8, x19, #0x25 ', 'b.ne 148df8 ', '148df8:', 'str x8, [x22, #96]')
    check_sequence(function_body(code, 'oplus_chg_track_driver_init'),
                   '198984:', '.text+0x199188', '19898c:', 'str x8, [x19, #2152]')
    check_sequence(function_body(code, 'oplus_mms_get_item_data'),
                   '146b64:', 'tbnz w3, #0, 146b74 ', 'ldrb w8, [x0, #1412]', 'cmp w8, #0x1 ',
                   'b.ne 146b7c ', 'mov w2, wzr', 'CALL26 oplus_mms_item_update')
    check_sequence(function_body(code, '__oplus_mms_publish_msg'),
                   '147100:', 'cbz w8, 147120 ', 'ldr w8, [x20, #32]', 'cbnz w8, 147120 ',
                   '147114:', 'mov w2, #0x1 ', 'CALL26 oplus_mms_item_update')
    for name, pc in [('batt_bal', 'a79c4'), ('sub_gauge', '156ee4'), ('gauge', '157ad4')]:
        check_sequence(function_body(code, 'oplus_mms_' + name + '_update'),
                       pc + ':', 'mov w2, #0x1 ', 'CALL26 oplus_mms_item_update')
    check_sequence(function_body(code, 'oplus_monitor_probe'),
                   '188018:', 'CALL26 oplus_chg_track_driver_init', 'tbnz w0, #31, 1883c0 ')
    monitor_remove = function_body(code, 'oplus_monitor_remove')
    check_sequence(monitor_remove, '18866c:', 'CALL26 oplus_mms_unsubscribe', 'mov x0, x19',
                   'CALL26 oplus_chg_track_driver_exit', '188680:', 'str xzr, [x20, #168]',
                   'CALL26 devm_kfree')
    require('kthread_stop' not in monitor_remove and 'cancel_delayed_work_sync' not in monitor_remove,
            'review outer tracker shutdown')
    check_sequence(function_body(code, 'oplus_chg_track_driver_init'),
                   '196214:', 'mov w2, #0x800 ', 'str x19, [x20, #216]', 'str x20, [x19, #8]',
                   'CALL26 kmalloc_trace', 'str x0, [x19, #2120]', 'cbz x0, 196808 ',
                   '19684c:', 'ldr x0, [x19, #2120]', 'CALL26 kfree', 'CALL26 devm_kfree',
                   '19844c:', '.text+0x1a2334', 'mov x1, x19', 'CALL26 kthread_create_on_node',
                   'b.cc 198488 ', 'str x0, [x19, #16]', 'b 198a50 ', '198488:', 'mov x21, x0',
                   'CALL26 wake_up_process', 'str x21, [x19, #16]', '198920:', 'tbnz w21, #31, 198a50 ',
                   '<oplus_chg_track_prechg_r_mutual_notify_reg>', 'tbnz w0, #31, 198a38 ',
                   'CALL26 alloc_workqueue', 'str x0, [x19, #2112]', 'str x21, [x19, #2128]',
                   '198a1c:', 'str x19, [x9]', '.bss+0xc0c0',
                   '198a3c:', 'ldr x0, [x19, #24]', 'cbz x0, 198a50 ', 'b.hi 198a50 ',
                   '198a4c:', 'CALL26 oplus_mms_unsubscribe', '198a50:', 'CALL26 __kfifo_free',
                   'CALL26 __kfifo_free', 'b 19684c ')
    check_sequence(function_body(code, 'oplus_chg_track_driver_exit'),
                   '199484:', 'ldr x20, [x0, #216]', '1994d4:', 'ldr x0, [x20, #2120]')
    check_sequence(function_body(code, 'p9415_event_process'),
                   '2371d4:', 'mov w8, #0x4 ', 'mov w1, #0x14 ', 'str w8, [x19, #104]',
                   'CALL26 oplus_chg_ic_virq_trigger')
    # Distinguish the list lock from the selector and from tracker field locks.
    check_sequence(body_at(code, 0xe3c4c, 'clean_overwrite_store'),
                   'e3c78:', 'CALL26 mutex_lock', 'e3c94:', 'ldr w10, [x23, #568]',
                   'e3cf4:', 'CALL26 mutex_unlock')
    for name, load, register, access in (
            ('oplus_chg_track_wired_high_reverse_err_trigger_work', '1a0930:', 'x22', '1a0948:'),
            ('oplus_chg_track_wired_reverse_chg_trigger_work', '1a161c:', 'x21', '1a1634:'),
            ('oplus_chg_track_thread', '1a2740:', 'x21', '1a2760:')):
        check_sequence(function_body(code, name), load, 'ldr '+register+',', '.bss+0xc0c0',
                       'cbz '+register+',', 'CALL26 ktime_get_real_ts64', access,
                       'ldrsw x9, ['+register+', #13768]')
    check_sequence(function_body(code, 'oplus_chg_track_wired_mul_break_trigger_work'),
                   '1a1d9c:', 'ldr x24, [x8]', '.bss+0xc0c0', 'cbz x24,', 'add x0, x24, x8',
                   'CALL26 mutex_lock', 'ldr w8, [x24, x28]', '1a1e54:', 'CALL26 mutex_unlock')
    # The IC and MMS modules both define overwrite_store. Bind the IC instance.
    check_sequence(body_at(code, 0xe391c, 'overwrite_store'),
                   'e3958:', 'add x0, x26, #0x260 ', 'CALL26 mutex_lock', 'CALL26 mutex_unlock',
                   'e3b9c:', 'ldr w8, [x26, #568]', 'e3bb4:', 'add x0, x26, #0x260 ',
                   'e3bbc:', 'CALL26 mutex_lock', 'e3bec:', 'CALL26 mutex_unlock')
    require('CALL26 cancel_' not in function_body(code, 'oplus_chg_track_driver_exit'),
            'review tracker cancellation before release')
    check_sequence(body_at(code, 0xe38c8, 'data_show'), 'e38d4:', 'ldr x0, [x0, #152]',
                   'e38d8:', 'ldr w1, [x0, #568]', 'CALL26 oplus_chg_ic_debug_get_func_data')
    check_sequence(body_at(code, 0xe38f0, 'data_store'), 'e38fc:', 'ldr x0, [x0, #152]',
                   'e3900:', 'ldr w1, [x0, #568]', 'CALL26 oplus_chg_ic_debug_set_func_data')
    check_sequence(function_body(code, 'oplus_chg_track_driver_init'),
                   '19844c:', 'ADR_PREL_PG_HI21 .text+0x1a2334', '198464:', 'CALL26 kthread_create_on_node',
                   '198468:', 'cmn x0, #0xfff', 'b.cc 198488 ', '198474:', 'str x0, [x19, #16]',
                   '198488:', 'mov x21, x0', '19848c:', 'CALL26 wake_up_process',
                   '198494:', 'str x21, [x19, #16]')
    tracker_exit = function_body(code, 'oplus_chg_track_driver_exit')
    require('[x20, #16]' not in tracker_exit and 'blr ' not in tracker_exit,
            'review tracker thread access or indirect join in exit')
    require(all(token not in body for body in (tracker_exit, monitor_remove)
                for token in ('wait_for_completion', 'kthread_park', 'kthread_stop', 'kthread_flush')),
            'review tracker task waiting mechanism')
    require(len(re.findall(r'R_AARCH64_\w+\s+kthread_stop\b', code)) == 3,
            'review indirect kthread_stop references')
    # Direct kthread_stop calls in this image belong to other drivers.
    for caller, address in (('oplus_comm_driver_probe', '1190c:'),
                            ('oplus_comm_driver_remove', '12348:'),
                            ('oplus_chg_reverse_remove', 'acee4:')):
        check_sequence(function_body(code, caller), address, 'CALL26 kthread_stop')
    require(len(re.findall(r'R_AARCH64_CALL26\s+kthread_stop\b', code)) == 3, 'review tracker stop callers')
    # devres matching compares pointers, not registration epochs.
    check_sequence(function_body(code, 'devm_oplus_chg_ic_match'),
                   'ldr x8, [x1]', 'ldr x9, [x2]', 'cmp x8, x9', 'cset w0, eq', 'ret')
    # The next link is loaded after the release request. A grace period
    # alone does not establish that the pointer remains live at e32e4.
    check_sequence(function_body(code, 'devm_oplus_chg_ic_release'),
                   'ldr w9, [x8, #240]', 'mov w23, #0x50 ', 'ldr x8, [x8, #232]',
                   'add x0, x24, #0x18 ', 'CALL26 mutex_lock', 'CALL26 synchronize_rcu',
                   'mov x1, x20', 'e32e0:', 'CALL26 devm_kfree', 'e32e4:', 'ldr x20, [x20]',
                   'e32e8:', 'cmp x20, x25', 'b.eq e3294 ',
                   'CALL26 __list_del_entry_valid', 'tbz w0, #0, e32cc ',
                   'ldp x9, x8, [x20]', 'str x8, [x9, #8]', 'str x9, [x8]', 'b e32cc ')
    # Release unlinks the IC under the list lock only after device teardown.
    check_sequence(function_body(code, 'devm_oplus_chg_ic_release'),
                   'e3414:', 'CALL26 device_destroy', 'e3428:', 'CALL26 ida_free',
                   'e3434:', 'CALL26 mutex_lock', 'CALL26 __list_del_entry_valid',
                   'tbz w0, #0, e3454 ', 'ldp x9, x8, [x20, #40]', 'str x8, [x9, #8]',
                   'str x9, [x8]', 'stp x8, x21, [x20, #40]',
                   'e3464:', 'CALL26 mutex_unlock', 'e346c:', 'CALL26 kfree')
    check_sequence(function_body(code, 'ic_register_callback_work'),
                   'e3594: R_AARCH64_ADD_ABS_LO12_NC .data+0x7098', 'CALL26 mutex_lock',
                   'e35c4:', 'strb w8, [x19, #152]', 'CALL26 __list_del_entry_valid',
                   'e35f8:', 'CALL26 mutex_unlock', 'ldp x8, x1, [x19, #136]',
                   'mov x0, xzr', 'mov w2, #0x1 ', 'e3620:', 'blr x8', 'CALL26 kfree')
    check_sequence(function_body(code, 'oplus_chg_track_upload_trigger_data'),
                   '19f298:', 'add x0, x21, #0x828 ', 'str wzr, [x21, #2056]',
                   'CALL26 __wake_up', '19f2b0:', 'add x0, x21, #0x808 ',
                   'mov w1, #0x2ee ', 'CALL26 wait_for_completion_timeout')
    # Both immediate callers drop the registry lock before dispatch.
    check_sequence(function_body(code, '__oplus_chg_ic_wait_ic'),
                   'e21c0:', 'sub x20, x22, #0x28 ', 'CALL26 mutex_unlock',
                   'cbz x20, e21e4 ', 'mov x0, x20', 'e21d0:', '<oplus_chg_ic_call>')
    check_sequence(function_body(code, '__oplus_chg_ic_register'),
                   'e2f90:', 'CALL26 mutex_unlock', 'ldr x0, [x19, #432]',
                   'CALL26 kobject_uevent', 'mov x0, x19', 'e2fa4:', '<oplus_chg_ic_call>')
    check_sequence(function_body(code, 'oplus_chg_track_driver_init'),
                   '196ef4:', 'add x0, x19, #0x810 ', 'str wzr, [x19, #2056]',
                   'CALL26 __init_swait_queue_head')
    # +168 from the list link is +152 from the timeout work. The
    # publisher claims the registration before dropping the list lock.
    check_sequence(function_body(code, 'oplus_chg_ic_call'),
                   'e3674: R_AARCH64_ADD_ABS_LO12_NC .data+0x7098',
                   'e3684:', 'CALL26 mutex_lock', 'mov w25, #0x1 ', 'CALL26 strcmp',
                   'e36c4:', 'strb w25, [x20, #168]', 'CALL26 __list_del_entry_valid',
                   'e3714:', 'CALL26 mutex_unlock', 'e374c:', 'add x0, x20, #0x10 ',
                   'CALL26 cancel_delayed_work_sync', 'ldp x8, x1, [x20, #152]',
                   'mov x0, x19', 'mov w2, wzr', 'e3778:', 'blr x8')
    # The only put_device calls resolve to MMS paths, not the RX selector.
    require(not re.search(r'R_AARCH64_\w+\s+get_device\b', code)
            and re.findall(r'([a-f0-9]+): R_AARCH64_\w+\s+put_device\b', code) ==
            ['148418', '1487ac'], 'review external IC device references')
    require(not re.search(r'R_AARCH64_(?!CALL26)\w+\s+(?:wait_for_completion\w*|kthread_\w+)\b', code),
            'review indirect tracker wait or task imports')
    selector = body_at(code, 0xe3810, 'func_id_store')
    parse = selector[selector.index('e3840:'):selector.index('e3870:')]
    require(re.findall(r'CALL26 (\w+)', parse) == ['kstrtoint'] and 'blr ' not in parse,
            'review RX object reference during selector parse')
    require('CALL26 mutex_lock' not in selector, 'review RX selector serialization')
    check_sequence(selector, 'e3840:', 'ldr x20, [x0, #152]', 'e3870:', 'str w8, [x20, #568]')
    check_sequence(body_at(code, 0xe391c, 'overwrite_store'), 'e393c:', 'ldr x26, [x0, #152]',
                   'e394c:', 'ldr w0, [x26, #568]')
    check_sequence(body_at(code, 0xe3810, 'func_id_store'), 'CALL26 kstrtoint',
                   'cbz w0, e386c ', 'e3870:', 'str w8, [x20, #568]')
    check_sequence(function_body(code, 'oplus_chg_ic_overwrite_support'), 'e603c:', 'mov w0, #0x1 ', 'ret')
    check_sequence(body_at(code, 0xe391c, 'overwrite_store'),
                   'e394c:', 'ldr w0, [x26, #568]', 'CALL26 oplus_chg_ic_overwrite_support',
                   'CALL26 mutex_lock', 'e3978:', 'ldr w9, [x26, #568]', 'CALL26 synchronize_rcu',
                   'CALL26 mutex_unlock', 'CALL26 oplus_chg_ic_debug_data_check', 'CALL26 devm_kmalloc',
                   'e3b9c:', 'ldr w8, [x26, #568]', 'str w8, [x0], #28', 'CALL26 memcpy',
                   'CALL26 mutex_lock', 'CALL26 __list_add_valid', 'e3be0:', 'stlr x23, [x20]',
                   'CALL26 mutex_unlock')
    check_sequence(function_body(code, 'oplus_chg_track_driver_init'),
                   '1961a4:', 'mov x20, x0', '1961c8:', 'mov x19, x0', '19621c:', 'str x19, [x20, #216]',
                   '19685c:', 'CALL26 devm_kfree', '196860:', 'str xzr, [x20, #216]',
                   '198a1c:', 'str x19, [x9]', '.bss+0xc0c0')
    check_sequence(function_body(code, 'oplus_chg_vr_get_event_code'),
                   '1323bc:', 'mov w1, #0x82 ', 'CALL26 oplus_chg_ic_debug_get_func',
                   '1323d0:', 'mov x1, x21', '1323f0:', 'blr x8', 'tbnz w20, #31, 132408 ')
    check_sequence(function_body(code, 'ic_auto_debug_oplus_ic_func_rx_get_event_code'),
                   'ecbf4:', 'mov w1, #0x82 ', 'CALL26 oplus_chg_ic_get_overwrite_data',
                   'cbnz x0, ecc48 ', 'blr x21', 'ecc54:', 'CALL26 oplus_chg_ic_debug_data_check',
                   'tbz w0, #0, ecc7c ', 'mov w1, wzr', 'CALL26 oplus_chg_ic_get_item_data',
                   'ecc74:', 'str w8, [x19]')
    check_sequence(function_body(code, 'oplus_chg_ic_get_item_data'), 'e0d54:', 'ldur x0, [x11, #12]')
    check_sequence(function_body(code, 'oplus_monitor_remove'),
                   '1885a0:', 'ldr x19, [x0, #168]', 'mov x20, x0', 'CALL26 oplus_mms_unsubscribe',
                   '188674:', 'CALL26 oplus_chg_track_driver_exit', '188680:', 'str xzr, [x20, #168]',
                   'CALL26 devm_kfree')
    check_sequence(function_body(code, 'p9415_get_event_code'),
                   '235d64:', 'ldr w8, [x8, #104]', 'str w8, [x1]')
    check_sequence(function_body(code, 'oplus_chg_wls_mms_init_work'),
                   '86b04:', '.text+0x90cc0', 'mov w1, #0x14 ', 'CALL26 oplus_chg_ic_virq_register')
    check_sequence(function_body(code, 'oplus_chg_wls_event_changed_handler'),
                   '90ccc:', 'system_wq', 'mov w9, #0x15f0 ', 'add x2, x1, x9', 'CALL26 queue_work_on')
    check_sequence(function_body(code, 'oplus_chg_wls_event_changed_handler_work'),
                   '8800c:', 'CALL26 oplus_chg_wls_rx_get_event_code', 'tbnz w0, #31, 880bc ',
                   'cmp w8, #0x4 ', 'b.eq 882a4 ', '88138:', 'cmp w8, #0x1 ', 'b.eq 88190 ',
                   '8819c:', 'CALL26 oplus_chg_wls_rx_get_rx_mode', '882a4:', 'ldrb w8, [x19, #1100]',
                   'b.ne 8831c ', 'CALL26 cancel_delayed_work')
    check_sequence(function_body(code, 'oplus_chg_track_driver_exit'),
                   '199498:', 'CALL26 oplus_chg_unreg_mutual_notifier', 'CALL26 oplus_mms_unsubscribe',
                   'CALL26 oplus_mms_unsubscribe', 'CALL26 debugfs_remove', '1994d8:', 'CALL26 kfree',
                   'CALL26 kfree', 'CALL26 devm_kfree', '1994f8:', 'mov x1, x20', 'CALL26 devm_kfree')
    check_sequence(function_body(code, 'oplus_chg_track_upload_trigger_data'),
                   '19f074:', 'ldr x21, [x8]', '.bss+0xc0c0', 'cbz x21, 19f398 ',
                   '19f1e4:', 'add x0, x21, #0x90 ', 'CALL26 mutex_lock', 'add x0, x21, #0x60 ',
                   'CALL26 mutex_lock', '19f234:', 'mov w8, #0x1 ', '19f244:', 'strb w8, [x21, #40]',
                   'CALL26 chg_exception_report', 'CALL26 mutex_unlock', 'add x0, x21, #0x828 ',
                   'str wzr, [x21, #2056]', 'CALL26 __wake_up', 'mov w1, #0x2ee ',
                   'CALL26 wait_for_completion_timeout', 'cbz w0, 19f2e0 ', 'ldr x8, [x21, #2128]',
                   'tbz w8, #0, 19f2f0 ', '19f2e8:', 'add x0, x21, #0x850 ', 'CALL26 cancel_delayed_work_sync',
                   '19f390:', 'add x0, x21, #0x90 ', 'CALL26 mutex_unlock')
    check_sequence(function_body(code, 'oplus_chg_wls_event_changed_handler_work'),
                   '87ff4:', 'str xzr, [sp]', '8819c:', 'CALL26 oplus_chg_wls_rx_get_rx_mode',
                   'ldr w8, [sp]', 'sub w8, w8, #0x2 ', 'cmp w8, #0x2 ', 'b.hi 8843c ',
                   'CALL26 oplus_chg_wls_nor_set_vindpm')
    check_sequence(function_body(code, 'oplus_chg_send_match_q_work'),
                   '82fcc:', 'str wzr, [sp, #8]', '83090:', 'CALL26 oplus_chg_wls_rx_get_rx_mode',
                   'ldr w8, [sp, #8]', 'sub w8, w8, #0x2 ', 'cmp w8, #0x2 ', 'b.hi 8304c ',
                   '<oplus_chg_wls_get_epp_qf_value>')
    check_sequence(function_body(code, 'oplus_chg_wls_rx_handle_state_bpp'),
                   '6d5c8:', 'CALL26 oplus_chg_wls_rx_get_rx_mode', 'tbnz w0, #31, 6d748 ')
    check_sequence(function_body(code, 'oplus_chg_track_thread'),
                   '1a236c:', 'tbz w0, #0, 1a23ac ', '1a23d0:', 'b 1a2420 ',
                   '1a23f4:', 'ldr x1, [x19, #2112]', 'CALL26 queue_delayed_work_on',
                   '1a2424:', 'CALL26 mutex_lock', 'ldrb w8, [x19, #40]', 'tbnz w8, #0, 1a2490 ',
                   '1a2498:', 'ldrb w8, [x19, #40]', 'tbnz w8, #0, 1a24ac ',
                   '1a24ac:', 'add x0, x19, #0x60 ', 'CALL26 mutex_lock',
                   '1a24bc:', 'strb wzr, [x19, #40]', '1a29f0:', 'cbz w28, 1a23f4 ')
    check_sequence(function_body(code, 'p9415_get_rx_mode'),
                   '233b1c:', 'mov w8, #0x31 ', 'str w8, [x19, #68]', 'ldr w8, [x19, #72]',
                   '233c20:', 'str w8, [x19, #68]', '233c3c:', 'str wzr, [x19, #68]',
                   '233d24:', 'str w8, [x19, #72]', '233d3c:', 'str w8, [x19, #72]',
                   '233d48:', 'str w8, [x19, #72]')
    check_sequence(function_body(code, 'p9415_connect_work'),
                   '2326b8:', 'sub x26, x0, #0x1d8 ', 'mov x19, x0', '232840:', 'sub x20, x19, #0x1a5 ',
                   'tbz w25, #0, 2328cc ', '2328d0:', 'mov w1, #0x13 ', 'strb wzr, [x20]',
                   'CALL26 oplus_chg_ic_virq_trigger', 'sub x8, x19, #0x1a4 ', 'str xzr, [x8]',
                   'mov w1, #0x7 ', '2328fc:', 'CALL26 oplus_chg_ic_virq_trigger')
    check_sequence(function_body(code, 'oplus_chg_vr_init'),
                   '12e750:', 'CALL26 devm_kmalloc', 'str x0, [x19, #24]', 'cbz x0, 12e924 ',
                   '12e784:', 'CALL26 of_get_oplus_chg_ic', 'ldr x8, [x19, #24]', 'str x0, [x8, x24]')
    check_sequence(function_body(code, 'sc8547d_driver_probe'),
                   '21db38:', 'b.ne 21dbd8 ', 'CALL26 oplus_voocphy_chip_is_null',
                   'tbz w0, #0, 21dc48 ', 'mov w1, #0x7 ', 'CALL26 i2c_smbus_read_byte_data',
                   'tbnz w0, #31, 21e0d4 ', '.data+0x191e8', 'str x8, [x21, #16]',
                   'CALL26 oplus_register_voocphy')
    for name, first, reload, call, result in (
            ('interrupt_handler', '1f1b84', '1f1c30', '1f1c54', 'w8'),
            ('int_disable_chg', '1f1edc', '1f1f58', '1f1f7c', 'w2')):
        check_sequence(function_body(code, 'oplus_voocphy_' + name),
                       first + ':', 'ldr x8, [x8, #144]', reload + ':', 'ldr x8, [x19, #16]',
                       'ldr x8, [x8, #144]', call + ':', 'blr x8', f'and {result}, w0, #0xff',
                       f'str {result}, [x19, #2672]')
    tracker_exit = function_body(code, 'oplus_chg_track_driver_exit')
    check_sequence(tracker_exit, 'CALL26 oplus_mms_unsubscribe', 'CALL26 oplus_mms_unsubscribe',
                   '1994d4:', 'ldr x0, [x20, #2120]', 'CALL26 kfree', '1994fc:', 'CALL26 devm_kfree')
    require(not any(x in tracker_exit for x in ('kthread_stop', 'cancel_delayed_work', 'flush_work')),
            'review tracker stop and drain')
    check_sequence(function_body(code, 'oplus_chg_track_thread'),
                   '1a2368:', 'CALL26 kthread_should_stop', 'tbz w0, #0, 1a23ac ',
                   '1a2370:', 'mov w0, wzr', '1a23a8:', 'ret',
                   '1a240c:', 'CALL26 queue_delayed_work_on', 'CALL26 kthread_should_stop',
                   '1a241c:', 'tbnz w0, #0, 1a2370 ', '1a2428:', 'ldrb w8, [x19, #40]',
                   'CALL26 prepare_to_wait_event', 'cbnz x0, 1a2874 ', 'CALL26 schedule',
                   'CALL26 prepare_to_wait_event', 'ldrb w8, [x19, #40]', 'b.ne 1a2460 ',
                   'CALL26 finish_wait', '1a287c:', 'CALL26 mutex_unlock', 'b 1a2374 ')
    check_sequence(function_body(code, 'wireless_fw_update'),
                   '1ca228:', 'CALL26 firmware_request_nowarn', 'cbz w0, 1ca264 ',
                   'ldr x9, [sp, #8]', 'cbz x9, 1ca2b0 ', 'ldr x8, [x9, #8]', 'cbz x8, 1ca2b0 ',
                   'ldr x3, [x9]', 'cbz x3, 1ca2b0 ', 'lsr x9, x3, #14', 'cbnz x9, 1ca304 ',
                   'CALL26 release_firmware', '1ca304:', 'ldrh w9, [x8, #150]', 'ldrh w8, [x8, #148]',
                   '<wireless_fw_check_for_update>', '<wireless_fw_send_firmware>',
                   'mov w1, #0x7d ', 'CALL26 wait_for_completion_timeout', 'cbz w0, 1ca418 ',
                   '1ca420:', 'mov w21, #0xffffff92', 'b 1ca2c4 ')
    check_sequence(function_body(code, 'sc8547_get_cp_error_type'),
                   '224f70:', '<sc8547_voocphy_check_cp_int_status>', 'tbz w0, #0, 224fbc ',
                   'ldr w4, [x19]', 'cmp w4, #0x1 ', 'b.lt 224fbc ')
    check_sequence(function_body(code, 'sc8547_voocphy_check_cp_int_status'),
                   '225bc8:', 'ldr x22, [x0, #64]', 'ldr w4, [x22, #636]', 'tbnz w4, #7, 225c18 ',
                   'ldrsb w8, [x0, #3102]', 'tbnz w8, #31, 225c18 ', 'and w4, w8, #0xffffff7f',
                   '225c4c:', 'str w4, [x22, #636]', 'ldrb w9, [x0, #3102]', 'tbz w9, #3, 225c94 ',
                   '225c84:', 'ldr w8, [x22, #636]', 'and w4, w8, #0xfffffff7', 'str w4, [x22, #636]')
    check_sequence(function_body(code, 'oplus_chg_track_thread'),
                   '1a23f4:', 'ldr x1, [x19, #2112]', '1a23f8:', 'mov w8, #0x3 ', 'add x2, x19, #0x850 ',
                   'str w8, [x19, #2312]', '1a240c:', 'CALL26 queue_delayed_work_on',
                   '1a2414:', 'CALL26 mutex_unlock', '1a2418:', 'CALL26 kthread_should_stop',
                   '1a24bc:', 'strb wzr, [x19, #40]')
    check_sequence(function_body(code, 'oplus_chg_track_upload_info_dwork'),
                   '1991a4:', 'add x0, x0, #0x88 ', 'CALL26 mutex_lock',
                   '1991ac:', 'ldur x0, [x19, #-8]', '1991b0:', 'CALL26 fb_kevent_send_to_user',
                   'mov w20, w0', 'add x0, x19, #0x88 ', '1991bc:', 'CALL26 mutex_unlock',
                   'cbz w20, 1991e8 ', 'ldr w8, [x19, #184]', 'cmp w8, #0x1 ',
                   'b.lt 1991f0 ', '1991d0:', 'ldur x1, [x19, #-16]', 'mov x2, x19',
                   'mov w3, #0x7d ', '1991e0:', 'CALL26 queue_delayed_work_on', '1991e4:',
                   'b 1991f0 ', '1991e8:', 'sub x0, x19, #0x48 ', 'CALL26 complete',
                   '199208:', 'ldr w8, [x19, #184]', 'sub w8, w8, #0x1 ', 'str w8, [x19, #184]',
                   '199238:', 'ldr w3, [x19, #184]', '199250:', 'b 199208 ')
    # A matching live list can transfer work beyond the sysfs callback.
    check_sequence(function_body(code, 'virq_store'),
                   'e3dbc:', 'CALL26 kstrtoint', 'e3dfc:', 'b.eq e3e24 ', 'add x21, x21, #0x50 ',
                   'CALL26 __rcu_read_lock', 'ldr x8, [x22, #24]', 'ldr x1, [x22, #16]',
                   'e3e64:', 'blr x8', 'CALL26 __rcu_read_unlock')
    check_sequence(function_body(code, 'oplus_chg_wls_mms_init_work'),
                   '86a80:', '.text+0x90c18', 'mov w1, #0x13 ', 'CALL26 oplus_chg_ic_virq_register')
    check_sequence(function_body(code, 'oplus_chg_wls_present_handler'),
                   '90c24:', 'system_wq', 'mov w9, #0x1560 ', 'add x2, x1, x9', 'CALL26 queue_work_on')
    check_sequence(function_body(code, 'oplus_chg_wls_driver_probe'),
                   '7b0c0:', 'str x21, [x19, #5472]', '.text+0x877c8', 'str x8, [x19, #5496]')
    check_sequence(function_body(code, 'oplus_chg_wls_present_handler_work'),
                   '87808:', 'mov x19, x0', '878b8:', '.rodata.str1.1+0x326a4',
                   '<get_client_vote>', 'b.le 87a98 ', 'sub x20, x19, #0x250 ',
                   'CALL26 cancel_delayed_work', 'system_wq', 'mov x2, x20',
                   'mov x3, xzr', '878ec:', 'CALL26 queue_delayed_work_on')
    check_sequence(function_body(code, 'oplus_chg_wls_epp_force_to_bpp_flag_clear_work'),
                   '872d4:', '.rodata.str1.1+0xe5fef', '<get_client_vote>', 'b.lt 87314 ',
                   'mov w2, wzr', '87300:', '<vote>', 'mov w1, wzr',
                   '87310:', '<oplus_chg_wls_rx_set_rx_mode>')
    check_sequence(function_body(code, 'oplus_chg_track_upload_trigger_data'),
                   '19f2bc:', 'cbz w0, 19f2e0 ', '19f2e0:', 'ldr x8, [x21, #2128]',
                   'tbz w8, #0, 19f2f0 ', '19f2e8:', 'add x0, x21, #0x850 ', 'CALL26 cancel_delayed_work_sync', '19f2f0:', 'ldr w8, [x20]')
    check_sequence(function_body(code, 'oplus_chg_wls_epp_force_to_bpp_loop_check'),
                   '77524:', 'str wzr, [sp, #4]', '77584:', '<oplus_chg_wls_rx_get_rx_mode>',
                   'cmp w8, #0x1e ', 'b.cc 77550 ', 'ldr w8, [sp, #4]', 'sub w8, w8, #0x5 ',
                   'cmn w8, #0x3 ', 'b.cc 77550 ', '<get_client_vote>', 'b.lt 77604 ',
                   'mov w20, #0x1310 ', 'CALL26 cancel_delayed_work', 'mov x3, xzr',
                   '775e0:', 'CALL26 queue_delayed_work_on')
    for action, number in [('get', 112), ('set', 113)]:
        check_sequence(function_body(code, f'oplus_chg_wls_rx_{action}_rx_mode'),
                       f'mov w1, #{number:#x} ', '<oplus_chg_ic_debug_get_func>', 'blr x8')
    check_sequence(function_body(code, 'oplus_normal_reverse_set_hw_ocp_work'),
                   'af0fc:', 'ldr w19, [x8, #1308]', 'cbz w19, af278 ', 'mov w1, #0x583 ',
                   '<oplus_chg_ic_debug_get_func>', 'mov w1, w19', 'af140:', 'blr x8')
    check_sequence(function_body(code, 'resistance_show'),
                   '1c9b44:', 'mov x9, #0x1500000000 ', 'mov w2, #0x18 ', 'stur x9, [sp, #12]',
                   '<battery_chg_write>', 'tbnz w0, #31, 1c9ba4 ', 'ldr x8, [x20, #328]',
                   'ldr w3, [x8, #84]', 'CALL26 scnprintf')
    check_sequence(function_body(code, 'ufcs_pr_handle_cv'),
                   '57b28:', 'ldr w3, [x0, #3864]', '57d7c:', 'ldr w8, [x0, #3924]',
                   'ldr w9, [x0, #3868]', 'neg w9, w9', 'madd w8, w8, w3, w9',
                   'cmp w8, #0x3e7 ', 'b.gt 57c90 ')
    # On duplicate-name rejection the list lock is dropped before file removal.
    register = function_body(code, '__oplus_chg_ic_register')
    check_sequence(register, 'e2c00:', 'CALL26 device_create', 'e2c78:', 'CALL26 device_create_file',
                   'e2d40:', 'CALL26 device_create_file', 'cbz w0, e2e44 ',
                   'e2d70:', 'CALL26 device_destroy', 'CALL26 ida_free', 'CALL26 kfree',
                   'e2e4c:', 'CALL26 mutex_lock', 'e2e84:', 'CALL26 strcmp',
                   'cbnz w0, e2e6c ', 'e2ea4:', 'CALL26 mutex_unlock',
                   'e2eb4:', 'CALL26 device_remove_file', 'e2f54:', 'CALL26 device_remove_file',
                   'e2f58:', 'b e2d58 ')
    # The online path reloads the parent after exit. Private storage
    # is released before the outer device's pointer is cleared.
    check_sequence(function_body(code, 'oplus_virtual_rx_probe'),
                   '12e16c:', 'str x0, [x19, #168]',
                   '12e214:', '<devm_oplus_chg_ic_register>', '12e21c:', 'str x0, [x21, #8]',
                   '12e220:', 'cbz x0, 12e2ac ')
    check_sequence(function_body(code, 'cleanup_module'), '10:', '<oplus_chg_modules_exit>')
    check_sequence(function_body(code, 'oplus_chg_modules_exit'),
                   '34:', '__oplus_chg_module_start', '54:', 'lsl #5', '60:', '64:',
                   '6c:', '70:', '74:', '78:', '88:', '8c:', '90:', 'blr x8',
                   '98:', '9c:', 'b.gt')
    check_sequence(function_body(code, 'oplus_virtual_rx_exit'),
                   'b18:', '.data+0x8180', 'b1c:', '.data+0x8180',
                   'b20:', 'CALL26 platform_driver_unregister')
    check_sequence(function_body(code, 'oplus_virtual_rx_remove'),
                   '12e3a8:', 'ldr x20, [x0, #168]', '12e3b0:', 'ldr x1, [x20, #8]',
                   'ldrb w8, [x1, #224]', 'cmp w8, #0x1 ', 'b.ne 12e3d0 ',
                   '12e3c8:', '<oplus_chg_vr_exit>', '12e3cc:', 'ldr x1, [x20, #8]',
                   '12e3d4:', '<devm_oplus_chg_ic_unregister>', '12e3e0:', 'CALL26 devm_kfree',
                   '12e3e8:', 'str xzr, [x19, #168]')
    # Both delete outcomes reinitialize the embedded node. Only one
    # outcome repairs the neighbours, so self-links cannot prove removal.
    check_sequence(function_body(code, 'oplus_mms_notify_caller'),
                   '148ca8:', 'str x24, [x22]', 'str x21, [x26, x8]', 'str x22, [x21]',
                   '148d04:', 'CALL26 __list_add_valid', 'tbz w0, #0, 148cb4 ',
                   '148d10:', 'str x22, [sp, #16]', 'b 148ca8 ',
                   '148f7c:', 'str x20, [x20]', '148f84:', 'str x20, [x20, #8]',
                   '148fcc:', 'CALL26 __list_del_entry_valid', 'tbz w0, #0, 148f7c ',
                   '148fd8:', 'str x8, [x9, #8]', 'str x9, [x8]', 'b 148f7c ')
    check_sequence(function_body(code, 'oplus_mms_get_item_data'),
                   '146a5c:', 'mov w0, #0xffffffed', 'b 146ae0 ',
                   '146a8c:', 'mov w0, #0xffffffea', 'b 146ae0 ',
                   '146ac4:', 'mov w0, #0xfffffdf4', 'b 146ae0 ',
                   '146b58:', 'str x8, [x2]', '146b90:', 'str x8, [x21]')
    vr = function_body(code, 'oplus_chg_vr_init')
    check_sequence(vr, '12e710:', 'ldr x8, [x20, #8]', '12e720:', 'ldr x19, [x8, #152]')
    for index, (site, reg, target, name) in enumerate((
            (0x12ec8c, 21, 0x132e9c, 'err'), (0x12ecd8, 24, 0x132ee0, 'present'),
            (0x12ed00, 26, 0x132f08, 'online'), (0x12ed28, 28, 0x132f30, 'offline'),
            (0x12ed74, 22, 0x132f58, 'event_changed'))):
        check_sequence(vr, f'{0x12ec38+8*index:x}:', f'adrp x{reg},', f'.text+0x{target:x}',
                       f'{site-12:x}:', f'mov x2, x{reg}', 'mov x3, x19', 'ldr x0, [x8, x27]',
                       f'{site:x}:', '<oplus_chg_ic_virq_register>')
        callback = function_body(code, f'oplus_chg_vr_{name}_handler')
        if name == 'err':
            check_sequence(callback, 'ldr x8, [x1, #8]', '<oplus_chg_ic_move_err_msg>',
                           'ldr x0, [x19, #8]', '<oplus_chg_ic_virq_trigger>')
        else:
            check_sequence(callback, 'ldr x0, [x1, #8]', '<oplus_chg_ic_virq_trigger>')
    check_sequence(function_body(code, 'oplus_chg_ic_virq_register'),
                   'e1270:', 'mov x21, x2', 'e1274:', 'mov w1, #0x20 ', 'e127c:', 'mov x19, x3',
                   'CALL26 devm_kmalloc', 'cbz x0, e12e0 ', 'e1288:', 'stp x19, x21, [x0, #16]',
                   'CALL26 mutex_lock', 'CALL26 __list_add_valid', 'tbz w0, #0, e12c4 ',
                   'stlr x20, [x22]', 'e12c4:', 'b e1368 ', 'e12d4:', 'CALL26 mutex_unlock',
                   'mov w0, wzr', 'e136c:', 'ldxr w8, [x23]', 'stxr w9, w8, [x23]',
                   'cbnz w9, e136c ', 'b e12d0 ')
    check_sequence(function_body(code, 'oplus_chg_ic_virq_release'),
                   'e1408:', 'CALL26 mutex_lock', 'e1414:', 'cmp x24, x22', 'b.eq e1498 ',
                   'e1434:', 'CALL26 synchronize_rcu',
                   'e1440:', 'CALL26 devm_kfree', 'e1444:', 'ldr x22, [x22]',
                   'e1450:', 'ldr x8, [x22, #16]', 'cmp x8, x20', 'b.ne e1444 ',
                   'e149c:', 'CALL26 mutex_unlock', 'e14a0:', 'mov w0, wzr')
    # Candidate async publishers. Matching an item number alone cannot
    # establish that the subscriber held a reference to this topic.
    for name, item, alloc, publish, dispose in (
            ('oplus_led_on_off_handler_work', 16, '193c8:', '193e0:', '193fc:'),
            ('oplus_vooc_set_vooc_started', 1, '3d380:', '3d394:', '3d3b0:'),
            ('oplus_vooc_set_sid', 3, '3d12c:', '3d140:', '3d15c:')):
        check_sequence(function_body(code, name), f'mov w2, #{item:#x} ', alloc,
                       '<oplus_mms_alloc_msg>', publish, '<oplus_mms_publish_msg>',
                       'tbz w0, #31,', dispose, 'CALL26 kfree')
    check_sequence(function_body(code, 'oplus_dual_chan_common_subs_callback'),
                   '4e4a4:', 'ldr x19, [x0, #136]', '4e4b8:', 'ldr x0, [x19, #8]',
                   '4e4c8:', '<oplus_mms_get_item_data>', '4e4d8:', 'strb w8, [x19, #80]')
    check_sequence(function_body(code, 'oplus_dual_chan_vooc_subs_callback'),
                   '4e530:', 'ldr x19, [x0, #136]', '4e54c:', 'ldr x0, [x19, #40]',
                   '4e55c:', '<oplus_mms_get_item_data>', '4e57c:', 'ldr x0, [x19, #40]',
                   '4e58c:', '<oplus_mms_get_item_data>')
    check_sequence(function_body(code, 'oplus_set_flash_mode'),
                   '103ac:', '<oplus_mms_alloc_msg>', '103b8:', 'ldr x0, [x20, #48]',
                   '103c0:', '<oplus_mms_publish_msg_sync>', 'tbz w0, #31, 103f4 ',
                   '103dc:', 'CALL26 kfree')
    check_sequence(function_body(code, 'oplus_mms_notify_caller'),
                   '148c90:', 'ldrb w23, [x1, #36]', '148cc0:', 'ldr x8, [x26, #48]',
                   'cbz w23, 148cf4 ', 'add x22, x26, #0x20 ', '148cf4:', 'add x22, x26, #0x10 ',
                   'CALL26 __rcu_read_unlock', 'cbz w23, 148f44 ', '148ef0:', 'ldr x8, [x20, #16]',
                   'sub x0, x20, #0xb0 ', 'mov w3, #0x1 ', '148f24:', 'blr x8',
                   '148f90:', 'ldr x8, [x20, #32]', 'sub x0, x20, #0xa0 ', 'mov w3, wzr', '148fc4:', 'blr x8')
    check_sequence(function_body(code, 'oplus_mms_publish_msg'),
                   '14706c:', '<__oplus_mms_publish_msg>', '147070:', 'mov w0, wzr', 'b 1470b4 ')
    check_sequence(function_body(code, 'oplus_mms_publish_msg_sync'),
                   '147284:', 'strb w8, [x1, #36]', '<__oplus_mms_publish_msg>',
                   'cbz w0, 1472dc ', '147294:', 'CALL26 kfree')
    check_sequence(function_body(code, 'oplus_mms_msg_work'),
                   '1490cc:', 'CALL26 __rcu_read_unlock', '1490d8:', '<oplus_mms_notify_caller>',
                   '1490e4:', 'CALL26 mutex_lock', 'CALL26 __list_del_entry_valid',
                   '149110:', 'CALL26 mutex_unlock', 'CALL26 synchronize_rcu', '14911c:', 'CALL26 kfree')
    check_sequence(function_body(code, 'oplus_chg_vr_init'),
                   '12e734:', 'tbnz w0, #31, 12e8e8 ', 'str w0, [x19, #16]',
                   'CALL26 devm_kmalloc', '12e754:', 'str x0, [x19, #24]', 'cbz x0, 12e924 ',
                   '12e8f4:', 'b.lt 12ebc4 ', '12e934:', 'mov w0, #0xfffffff4 ')
    check_sequence(function_body(code, 'oplus_chg_wls_mms_init_work'),
                   '86b80:', 'blr x8', 'cmn w0, #0xb ', 'b.ne 86cb0 ',
                   'LDST32_ABS_LO12_NC .data+0x4900', 'subs w8, w8, #0x1 ', 'b.ge 86c90 ',
                   '86c94:', 'str w8, [x20]', 'mov x2, x19', 'mov w3, #0x19 ',
                   'CALL26 queue_delayed_work_on', 'b 86d38 ')
    check_sequence(function_body(code, 'oplus_chg_vr_init'),
                   '12ee80:', 'blr x8', 'tbnz w0, #31, 12eec0 ',
                   '<oplus_chg_ic_set_parent>', 'b.lt 12ee44 ', 'mov w8, #0x1 ',
                   'strb w8, [x20, #224]', '12ef34:', 'blr x8', 'b 12eee8 ')
    # Update and publication use different locks. The caller subsequently
    # copies +96 under the read lock without testing the update result.
    check_sequence(function_body(code, 'oplus_mms_item_update'),
                   '146c34:', 'str xzr, [sp]', '146cf4:', 'blr x8',
                   '146cfc:', 'CALL26 mutex_unlock', '146d04:', 'CALL26 _raw_write_lock',
                   'ldr x8, [sp]', 'str x8, [x20, #96]', 'tbz w23, #0, 146e34 ',
                   '146d1c:', 'ldrb w10, [x9, #4]', 'cmp w10, #0x1 ', 'b.ne 146d98 ',
                   '146d2c:', 'str x8, [x9, #104]', '146e34:', 'mov w8, wzr', '146e4c:', 'strb w8, [x20, #32]',
                   '146e58:', 'CALL26 _raw_write_unlock')
    check_sequence(function_body(code, 'oplus_mms_get_item_data'),
                   '146b78:', 'CALL26 oplus_mms_item_update', '146b84:', 'CALL26 _raw_read_lock',
                   'ldr x8, [x19, #96]', 'str x8, [x21]', 'CALL26 _raw_read_unlock', 'mov w0, wzr')
    check_sequence(function_body(code, 'oplus_chg_vr_init'),
                   '12e798:', 'cbz x8, 12e93c ', '12e95c:', 'mov w20, #0xfffffff5 ',
                   '12e960:', 'tbz w21, #31, 12eb98 ', '12eba4:', 'str xzr, [x9, x8]',
                   'sub x8, x8, #0x30 ', 'b.ne 12eba0 ', 'CALL26 devm_kfree',
                   '12ebc8:', 'b.eq 12ef40 ', '12eeb4:', 'strb w8, [x20, #224]')
    check_sequence(function_body(code, 'oplus_chg_vr_get_func'),
                   '12e418:', 'cmp w1, #0x2 ', 'ldrb w8, [x0, #224]', 'tbnz w8, #0, 12e448 ')
    check_sequence(function_body(code, 'oplus_chg_vr_exit'),
                   '12f16c:', 'ldrb w8, [x0, #224]', 'cmp w8, #0x1 ', 'b.ne 12f3a0 ',
                   '12f17c:', 'strb wzr, [x0, #224]', '12f1e4:', 'mov w1, wzr',
                   '<oplus_chg_ic_debug_get_func>', 'ldr x9, [x19, #24]', '12f214:', 'blr x8',
                   'tbnz w4, #31, 12f1b8 ', '12f238:', 'b 12f1c4 ',
                   '12f324:', '<oplus_chg_ic_virq_release>', '12f360:', 'CALL26 devm_kfree',
                   '12f388:', 'CALL26 devm_kfree', '12f3a0:', 'mov w0, wzr')
    # RCU protects the list traversal. A queued pointer survives the read section.
    check_sequence(function_body(code, 'oplus_chg_ic_virq_trigger'),
                   'e1674:', 'CALL26 __rcu_read_lock', 'e16b0:', 'ldr x8, [x23, #24]',
                   'e16b8:', 'ldr x8, [x23, #16]', 'e16d4:', 'str x23, [x20, w25, sxtw #3]',
                   'e173c:', 'CALL26 __rcu_read_unlock', 'b e179c ', 'e1768:', 'ldp x1, x9, [x8, #16]',
                   'e1788:', 'blr x9', 'e17a4:', 'ldr x8, [x20, x28]', 'cbnz x8, e1768 ')
    check_sequence(function_body(code, 'oplus_chg_ic_virq_release'),
                   'e1408:', 'CALL26 mutex_lock', 'b.eq e1498 ', 'e1434:', 'CALL26 synchronize_rcu',
                   'e1440:', 'CALL26 devm_kfree', 'e1450:', 'ldr x8, [x22, #16]', 'cmp x8, x20',
                   'e1468:', 'CALL26 __list_del_entry_valid', 'tbz w0, #0, e1430 ',
                   'str x9, [x8]', 'b e1430 ', 'e149c:', 'CALL26 mutex_unlock', 'mov w0, wzr')
    check_sequence(function_body(code, 'p9415_exit'),
                   '232dcc:', 'ldrb w8, [x0, #224]', 'cmp w8, #0x1 ', 'b.ne 232ddc ',
                   'strb wzr, [x0, #224]', 'mov w0, wzr', 'ret')
    # The private topic cache can reach another callback via item +24.
    check_sequence(function_body(code, 'oplus_mms_get_item_data'),
                   '146b54:', 'ldr x8, [x8, #120]', '146b64:', 'tbnz w3, #0, 146b74 ',
                   'ldrb w8, [x0, #1412]', 'b.ne 146b7c ', 'CALL26 oplus_mms_item_update')
    check_sequence(function_body(code, 'oplus_mms_item_update'),
                   '146cb8:', 'ldr x8, [x20, #24]', 'CALL26 mutex_lock',
                   '146cd0:', 'ldr x8, [x20, #24]', 'mov x0, x19', '146cf4:', 'blr x8')
    for slot, target, function, field in (
            (0xf78, 0x1e934, 'oplus_comm_update_led_on', 'mov w9, #0x1173 '),
            (0x1f90, 0x38628, 'oplus_vooc_update_vooc_started', 'ldrb w8, [x0, #2719]'),
            (0x2110, 0x38820, 'oplus_vooc_update_sid', 'ldr w8, [x0, #2676]')):
        require(callbacks.get(('.data', slot)) == ('.text', target), 'review MMS item binding')
        body = function_body(code, function)
        check_sequence(body, 'CALL26 oplus_mms_get_drvdata', field, 'str w8, [x19]')
        require('CALL26 oplus_mms_put' not in body, 'review MMS provider put')
    for name, offset in (('common', 8), ('vooc', 40)):
        reader = function_body(code, f'oplus_dual_chan_{name}_subs_callback')
        check_sequence(reader, 'ldr x19, [x0, #136]', f'ldr x0, [x19, #{offset}]',
                       'CALL26 oplus_mms_get_item_data')
        require('CALL26 oplus_mms_put' not in reader, 'review MMS callback ownership')
    check_sequence(function_body(code, 'oplus_chg_vr_init'),
                   '12e750:', 'CALL26 devm_kmalloc', 'str x0, [x19, #24]',
                   '12e784:', 'CALL26 of_get_oplus_chg_ic', 'str x0, [x8, x24]',
                   '12eb98:', 'mov w8, #0x30 ', 'str xzr, [x9, x8]',
                   '12ebb8:', 'ldr x1, [x19, #24]', 'CALL26 devm_kfree')
    dispatch = function_body(code, 'oplus_chg_vr_register_msg_callback')
    check_sequence(dispatch, '131af0:', 'ldr x8, [x23, #24]', '131b08:', 'ldr x9, [x23, #24]')
    require(not re.search(r'CALL26 (?:mutex_|_raw_spin_|synchronize_rcu)|\b(?:ldar|dmb) ', dispatch),
            'review virtual RX serialization')
    check_sequence(dispatch,
                   '131a70:', 'mov x21, x2', 'mov x22, x1', 'add x24, x24, #0x30 ',
                   '131abc:', 'mov w2, #0x7c ', 'CALL26 oplus_chg_ic_func_check_support_by_table',
                   '131af4:', 'ldr x0, [x8, x24]', 'mov w1, #0x7c ',
                   'CALL26 oplus_chg_ic_debug_get_func', 'mov x1, x22', 'mov x2, x21',
                   '131b18:', 'ldr x0, [x9, x24]', '131b34:', 'blr x8')
    check_sequence(function_body(code, 'p9415_connect_work'), '2327c0:', 'cbz x8, 232784 ',
                   '2327d4:', 'b.cs 2327f4 ', 'CALL26 gpiod_get_raw_value',
                   'cset w27, ne', '2328d0:', 'mov w1, #0x13 ', 'CALL26 oplus_chg_ic_virq_trigger',
                   '2328f0:', 'mov w1, #0x7 ', 'CALL26 oplus_chg_ic_virq_trigger')
    # The four direct RX registration sites pass a non-null function, not a withdrawal.
    registrations = re.findall(r'^\s*([0-9a-f]+): R_AARCH64_(?:CALL|JUMP)26\s+'
                               r'oplus_chg_wls_rx_register_msg_callback$', code, re.M)
    require(registrations == ['72518', '77194', '78c60', '79dec'], 'review RX registration callers')
    for site in registrations:
        start = int(site, 16) - 12
        window = re.search(rf'^\s*{start:x}:.*?^\s*{site}: R_AARCH64_CALL26', code, re.M | re.S)
        require(window, 'missing RX registration window')
        check_sequence(' '.join(window[0].split()), 'ADD_ABS_LO12_NC .text+0x73124 ',
                       'mov x1, x19', 'ldr x0, [x8, #16]')
    check_sequence(function_body(code, 'oplus_chg_wls_rx_register_msg_callback'),
                   '1348d4:', 'mov w1, #0x7c ', 'CALL26 oplus_chg_ic_debug_get_func',
                   'mov x1, x20', 'mov x2, x19', '134910:', 'blr x8')
    check_sequence(function_body(code, 'p9415_connect_work'),
                   '232790:', 'mov w27, wzr', '232798:', 'b.eq 232840 ',
                   '2327b4:', 'str wzr, [x23]', 'CALL26 wait_for_completion_timeout',
                   '2327e8:', 'cmp w27, w25, uxtb', 'b.ne 23279c ', '23283c:', 'b 232790 ')
    # The subscriber count is distinct from the initial lookup and device ref.
    for topic, offset in (('common', 8), ('vooc', 40)):
        callback = function_body(code, f'oplus_dual_chan_subscribe_{topic}_topic')
        check_sequence(callback, f'str x0, [x1, #{offset}]', 'CALL26 oplus_mms_subscribe')
        require('put_device' not in callback and 'oplus_mms_put' not in callback,
                'review dual channel topic transfer')
    check_sequence(function_body(code, 'oplus_mms_subscribe'), '147df8:', 'CALL26 _raw_spin_unlock',
                   '147e8c:', 'add x8, x19, #0x580 ', '147e98:', 'add w9, w9, #0x1 ')
    unsub = function_body(code, 'oplus_mms_unsubscribe')
    check_sequence(unsub, '147f00:', 'add x8, x20, #0x580 ', 'mov w9, #0xffffffff ',
                   'CALL26 synchronize_rcu', 'CALL26 kfree', '147f70:', 'sub w10, w10, w9')
    require('put_device' not in unsub, 'review unsubscribe device reference')
    first = function_body(code, 'oplus_mms_wait_topic')
    check_sequence(first, '147854:', 'CALL26 class_find_device', '14785c:', 'ldr x0, [x0, #152]',
                   '147890:', 'blr x21', '147898:', 'b 147980 ', '14789c:', 'add x8, x0, #0x580 ',
                   '1478a8:', 'add w9, w9, #0x1 ', '1478b4:', 'cbnz x0, 147874 ')
    require('put_device' not in first and 'oplus_mms_put' not in first,
            'review direct wait reference release')
    connect = function_body(code, 'p9415_connect_work')
    check_sequence(connect, '2326c0:', 'ldrb w9, [x8, #224]', 'tbz w9, #0, 2326f8 ',
                   '2327b0:', 'mov w1, #0xd ', 'CALL26 wait_for_completion_timeout',
                   'CALL26 gpiod_get_raw_value', '2327ec:', 'b.ne 23279c ',
                   '23285c:', 'tbz w25, #0, 2328cc ', '23287c:', 'CALL26 cancel_delayed_work_sync')
    require(connect.count('#224]') == 1, 'review P9415 connection online checks')
    # A topic found at first lookup can invoke the subscriber inline.
    check_sequence(function_body(code, 'oplus_mms_wait_topic'),
                   '147834:', 'mov x20, x2', 'mov x21, x1', 'CALL26 class_find_device',
                   '147874:', 'mov x1, x20', '147890:', 'blr x21', 'mov w0, wzr')
    check_sequence(function_body(code, 'p9415_init'), '232d88:', 'add x2, x8, #0x1e8 ',
                   'CALL26 queue_delayed_work_on', '232dac:', 'add x2, x8, #0x160 ',
                   'CALL26 queue_delayed_work_on')
    check_sequence(function_body(code, 'p9415_connect_work'), '23287c:',
                   'CALL26 cancel_delayed_work_sync', '232890:', 'add x2, x19, #0x88 ',
                   '23289c:', 'CALL26 queue_delayed_work_on')
    check_sequence(function_body(code, 'oplus_mms_wait_topic'), 'CALL26 mutex_unlock',
                   '147958:', 'ldrb w8, [x0, #1405]', '147964:', 'bl 147a44 ')
    check_sequence(function_body(code, 'oplus_mms_callback_work'),
                   '14918c:', 'sub x0, x0, #0x1a8 ', 'bl 147a44 ')
    # Reply paths target the same completion after cancellation.
    check_sequence(function_body(code, 'oplus_chg_wls_rx_msg_callback'),
                   '738ec:', 'CALL26 cancel_delayed_work_sync', '738f4:', 'add x0, x8, #0x308 ',
                   'CALL26 complete', '73c90:', 'cmp w19, #0xa2 ', 'CALL26 cancel_delayed_work_sync',
                   '73ca4:', 'b 738f4 ')
    check_sequence(function_body(code, 'oplus_chg_wls_standard_msg_handler'),
                   '74b58:', 'cmp w21, #0xa2 ', 'CALL26 cancel_delayed_work_sync',
                   '74b6c:', 'add x0, x8, #0x308 ', 'CALL26 complete')
    # Probe and remove refer to the same platform device and private allocation.
    check_sequence(function_body(code, 'oplus_dual_chan_probe'),
                   '4bcbc:', 'add x20, x0, #0x10 ', 'mov x21, x0', 'mov w1, #0x440 ',
                   'mov x0, x20', 'CALL26 devm_kmalloc', 'mov x19, x0', 'str x20, [x0]',
                   'str x19, [x21, #168]', '4c28c:', 'mov x2, x19', 'CALL26 oplus_mms_wait_topic',
                   '4c2a4:', 'mov x2, x19', 'CALL26 oplus_mms_wait_topic')
    check_sequence(function_body(code, 'oplus_mms_wait_topic'),
                   '147834:', 'mov x20, x2', 'mov x21, x1', '147874:', 'mov x1, x20', 'blr x21',
                   '1478d8:', 'stp x21, x20, [x0, #24]', 'CALL26 __list_add_valid')
    check_sequence(function_body(code, 'oplus_dual_chan_remove'),
                   '4c4fc:', 'ldr x1, [x0, #168]', 'add x0, x0, #0x10 ', 'CALL26 devm_kfree')
    # All three waits share +0x14308. Raw clears a different, overlapping byte range.
    for suffix, base, reg, wait, clear in (
            ('msg', '724dc', 'x23', '7267c', 'str xzr, [x21]'),
            ('raw_data', '77164', 'x24', '7727c', 'strb wzr, [x24, #769]'),
            ('data', '78c1c', 'x24', '78e0c', 'str xzr, [x22]')):
        check_sequence(function_body(code, 'oplus_chg_wls_send_' + suffix),
                       base + ':', f'add {reg}, x0, #0x14, lsl #12',
                       f'str wzr, [{reg}, #776]', f'add x0, {reg}, #0x308 ',
                       wait + ':', 'CALL26 wait_for_completion_timeout', clear)
    check_sequence(function_body(code, 'oplus_chg_wls_send_raw_data'),
                   '7730c:', 'str xzr, [x24, #760]')
    notify = function_body(code, 'oplus_mms_notify_caller')
    check_sequence(notify, '148ec0:', 'CALL26 _raw_write_unlock',
                   '148ef0:', 'ldr x8, [x20, #16]', 'sub x0, x20, #0xb0 ', 'blr x8',
                   '148f90:', 'ldr x8, [x20, #32]', 'sub x0, x20, #0xa0 ', 'blr x8')
    for name in ('oplus_mms_notify_caller', 'oplus_dual_chan_common_subs_callback',
                 'oplus_dual_chan_vooc_subs_callback'):
        body = function_body(code, name)
        require(all('CALL26 ' + symbol not in body
                    for symbol in ('get_device', 'put_device', 'kref_get', 'kref_put')),
                'review external MMS callback references')
    # The message mutex covers field publication, not the whole queue/wait interval.
    check_sequence(function_body(code, 'oplus_chg_wls_send_msg'),
                   '72620:', 'CALL26 mutex_lock', '72634:', 'CALL26 mutex_unlock',
                   '72664:', 'CALL26 queue_delayed_work_on', '7267c:', 'CALL26 wait_for_completion_timeout',
                   '72688:', 'cbnz x8, 726a8 ', '726a0:', 'CALL26 cancel_delayed_work_sync',
                   '726a8:', 'str xzr, [x21]')
    for suffix, pc in (('raw_data', '77300'), ('data', '78e2c')):
        check_sequence(function_body(code, 'oplus_chg_wls_send_' + suffix),
                       'CALL26 queue_delayed_work_on', pc + ':', 'CALL26 cancel_delayed_work_sync')
    # Both error logs rejoin the initial topic reads, even on failed subscribe.
    for topic, read, branch in (('common', '4d62c', '4d694'), ('vooc', '4d700', '4d7d8')):
        subscriber = function_body(code, f'oplus_dual_chan_subscribe_{topic}_topic')
        check_sequence(subscriber, 'CALL26 oplus_mms_subscribe', 'b.ne ' + read + ' ',
                       read + ':', 'CALL26 oplus_mms_get_item_data', 'CALL26 _printk',
                       branch + ':', 'b ' + read + ' ')
        require('CALL26 oplus_mms_unsubscribe' not in subscriber, 'review local rollback')
    check_sequence(function_body(code, 'oplus_dual_chan_subscribe_vooc_topic'),
                   '4d740:', 'cmp w9, #0x1 ', 'and w8, w8, #0xf ', 'cmp w8, #0x3 ',
                   'add x2, x19, #0x180 ', '4d790:', 'CALL26 queue_delayed_work_on')
    check_sequence(function_body(code, 'ic_auto_debug_oplus_ic_func_rx_get_cep_val'),
                   'mov w1, #0x6e ', 'ebd18:', 'blr x8', 'mov w1, #0x6e ',
                   'CALL26 oplus_chg_ic_get_overwrite_data', 'ebd54:', 'blr x21',
                   'ebd7c:', 'ldr w1, [x0, #24]', 'CALL26 oplus_chg_ic_debug_data_check',
                   'tbz w0, #0, ebdb0 ', 'CALL26 oplus_chg_ic_get_item_data',
                   'mov w0, wzr', 'str w8, [x19]', 'ebdd8:', 'b ebd34 ')
    # These external send paths can arm the same work independently of a
    # worker self-retry. The fourth queue argument is in ticks.
    for suffix, sites in (('msg', ('72648', '726f8')), ('raw_data', ('7723c', '772d4')),
                          ('data', ('78ddc',))):
        sender = function_body(code, 'oplus_chg_wls_send_' + suffix)
        for site in sites:
            check_sequence(sender, site + ':', 'add x2, x19, #0x298 ', 'mov w3, #0xfa ',
                           'CALL26 queue_delayed_work_on')
    for pc in ('4da3c', '4daa0'):
        check_sequence(function_body(code, 'oplus_dual_chan_set_buck_status'),
                       'CALL26 oplus_chg_ic_debug_get_func', 'ldr x0, [x19, #72]', pc + ':', 'blr x8')
    worker = function_body(code, 'oplus_chg_wls_send_msg_work')
    check_sequence(worker, '8352c:', 'tbz w9, #0, 8358c ', 'CALL26 oplus_chg_wls_get_cep',
                   'tbnz w0, #31, 835b8 ', '8357c:', 'cmp w8, #0x3 ', 'b.le 835e0 ',
                   'mov w0, #0xbb8 ', 'b 83624 ', '83598:', 'b.lt 8366c ',
                   '83614:', 'bl 773b0 ', 'tbnz w0, #31, 8365c ', 'mov w0, #0x3e8 ',
                   'CALL26 __msecs_to_jiffies', 'CALL26 queue_delayed_work_on', 'b 83678 ',
                   '83650:', 'bl 7433c ', 'tbz w0, #31, 83620 ', '83674:', 'CALL26 complete',
                   '83710:', 'b 8366c ')
    # The module has multiple local helpers with this name. Both calls here
    # relocate to offset zero of the cold text section.
    check_sequence(track, '4d3ac:', 'CALL26 .text.unlikely. ', '4d41c:', 'CALL26 .text.unlikely. ')
    cold = code.split('Disassembly of section .text.unlikely.:', 1)[1].split('\n\n', 2)
    clock = ' '.join(cold[1].split())
    check_sequence(clock, '0000000000000000 <track_get_local_time_s>:', 'CALL26 sched_clock',
                   'mov x9, #0x5a53 ', 'lsr x8, x0, #9', 'movk x9, #0xa09b, lsl #16',
                   'movk x9, #0xb82f, lsl #32', 'movk x9, #0x44, lsl #48', 'umulh x8, x8, x9', 'lsr x19, x8, #11', 'mov w0, w19')
    check_sequence(function_body(code, 'oplus_mms_subscribe'),
                   '147c38:', 'mov x19, x0', 'mov x23, x2', 'mov x22, x1', '147d48:', 'mov x0, x20',
                   '147da8:', 'str x23, [x20, #192]', '147db0:', 'stp x19, x22, [x20, #128]')
    for name, slot in (('common', 8), ('vooc', 40)):
        check_sequence(function_body(code, f'oplus_dual_chan_{name}_subs_callback'),
                       'ldr x19, [x0, #136]', f'ldr x0, [x19, #{slot}]', 'CALL26 oplus_mms_get_item_data')
    check_sequence(function_body(code, 'oplus_chg_wls_driver_probe'),
                   '7a9dc:', 'str x21, [x19, #664]', 'ADD_ABS_LO12_NC .text+0x834e0 ',
                   '7aa04:', 'str x8, [x19, #688]')
    check_sequence(function_body(code, 'oplus_chg_wls_get_cep'),
                   '1338cc:', 'mov w1, #0x6e ', 'CALL26 oplus_chg_ic_debug_get_func', '133900:', 'blr x8')
    check_sequence(function_body(code, 'p9415_get_cep_val'),
                   '2338c8:', 'mov w1, #0x33 ', 'mov w3, #0x1 ', 'bl 235dbc ',
                   'tbnz w0, #31, 233900 ', 'ldrsb w8, [sp, #4]', 'str w8, [x19]')
    for name, offset in (('rx_msg_callback', '738e8'), ('send_raw_data', '772fc'), ('send_data', '78e28')):
        check_sequence(function_body(code, 'oplus_chg_wls_' + name), offset + ':',
                       '#0x298 ', 'CALL26 cancel_delayed_work_sync')
    # Check the local remove body only. Device-managed actions may run later.
    remove = function_body(code, 'oplus_dual_chan_remove')
    check_sequence(remove, 'ldr x1, [x0, #168]', 'CALL26 devm_kfree',
                   'str xzr, [x19, #168]', '4c520:', 'ret')
    require(remove.count('CALL26') == 1 and 'JUMP26' not in remove and 'blr ' not in remove,
            'review dual channel teardown calls')
    for name, start, end in (('oplus_dual_chan_get_vbat_status', '4ba38:', '4ba50:'),
                             ('oplus_chg_dual_chan_check_work', '4c688:', '4c6a4:')):
        body = function_body(code, name)
        window = body[body.index(start):body.index(end)]
        require(window.count('CALL26') == 1 and not re.search(
            r'\b(?:cas\w*|swp\w*|ldar|ldaxr|ldxr|stxr|stlr|stlxr|dmb|blr) ', window),
            'review gauge cache publication')
    check_sequence(function_body(code, 'vote'), '5dec:', 'blr x8', 'tbz w0, #31, 5da8 ',
                   'mov w20, w0', '5e0c:', 'CALL26 mutex_unlock', 'b 5cec ')
    for offset, voter in (('41a53', 'BOOT_QUIET'), ('2a564', 'QUIET_MODE'), ('ddd17', 'AUDIO_MODE')):
        require(re.search(r'\[\s*' + offset + r'\]\s+WLS_' + voter + r'_VOTER\s*$', strings, re.M),
                'review wireless voter ' + voter)
    check_sequence(function_body(code, 'oplus_chg_wls_driver_probe'),
                   '7b054:', 'str x21, [x19, #5288]', 'ADD_ABS_LO12_NC .text+0x875e8 ',
                   'str x9, [x19, #5312]', '7b3fc:', 'ADD_ABS_LO12_NC .rodata.str1.1+0x41a53 ',
                   'mov w2, #0x1 ', 'mov w21, #0x14a8 ', 'CALL26 vote', '7b41c:',
                   'mul w0, w8, w9', 'CALL26 __msecs_to_jiffies', 'add x2, x19, x21',
                   'CALL26 queue_delayed_work_on', '7b440:', 'adrp x8')
    require(function_body(code, 'oplus_chg_wls_boot_quiet_clear_work').count('CALL26') == 1,
            'review quiet withdrawal retry')
    check_sequence(function_body(code, 'oplus_chg_wls_boot_quiet_clear_work'),
                   'ADD_ABS_LO12_NC .rodata.str1.1+0x41a53 ', 'mov w2, wzr', 'CALL26 vote',
                   '87610:', 'ldp x29, x30', '87614:', 'autiasp', '87618:', 'ret')
    check_sequence(function_body(code, 'oplus_chg_wls_driver_probe'),
                   'ADD_ABS_LO12_NC .text+0x814f8 ', 'CALL26 create_votable',
                   'str x0, [x19, #6384]', 'ADD_ABS_LO12_NC .text+0x81ba4 ',
                   'str x8, [x19, #280]')
    check_sequence(function_body(code, 'oplus_chg_wls_quiet_mode_vote_callback'),
                   '81520:', 'strb w9, [x8, #2627]', '81540:', 'mov w11, #0x19 ',
                   '81548:', '81570 ', '81558:', 'mov w0, wzr', '81570:',
                   'ldrb w10, [x8, #2626]', 'ldrb w8, [x8, #2628]',
                   'add x0, x1, #0x100 ', 'CALL26 cancel_delayed_work',
                   'add x2, x22, #0x100 ', 'CALL26 queue_delayed_work_on',
                   '81638:', 'b 81558 ')
    check_sequence(function_body(code, 'oplus_chg_wls_reset_variables'),
                   '8cea8:', 'ldr x0, [x19, #6384]', 'ADD_ABS_LO12_NC .rodata.str1.1+0x2a564 ',
                   'mov w2, wzr', 'CALL26 vote')
    sleep = function_body(code, 'oplus_chg_wls_proc_user_sleep_mode_write')
    for site, voter, enabled in (('8d684', 'ddd17', False), ('8d858', 'ddd17', True),
                                 ('8d970', '2a564', True), ('8d9c0', '2a564', False)):
        check_sequence(sleep, site + ':', 'ldr x0, [x20, #6384]',
                       'ADD_ABS_LO12_NC .rodata.str1.1+0x' + voter + ' ',
                       'mov w2, #0x1 ' if enabled else 'mov w2, wzr', 'CALL26 vote')
    # The subscription grace period protects a different object than the
    # override payload. Item serialization alone does not retain either.
    check_sequence(function_body(code, 'devm_oplus_mms_register'),
                   'ADD_ABS_LO12_NC .text+0x1489fc ', 'CALL26 __devres_alloc_node',
                   'str x20, [x21]', 'CALL26 devres_add')
    check_sequence(function_body(code, 'devm_oplus_mms_release'),
                   'ldr x0, [x1]', 'CALL26 oplus_mms_unregister')
    check_sequence(function_body(code, 'oplus_mms_unsubscribe'),
                   'add x8, x20, #0x580 ', 'CALL26 synchronize_rcu', 'CALL26 kfree',
                   '147f60:', 'ldxr w10, [x8]', 'stxr w11, w10, [x8]', 'b 147f0c ')
    unregister = function_body(code, 'oplus_mms_unregister')
    check_sequence(unregister, 'add x8, x19, #0x580 ', 'cbnz w8, 148bf4 ',
                   'add x0, x19, #0x98 ', 'strb w8, [x19, #1406]', 'CALL26 cancel_delayed_work_sync',
                   'add x0, x19, #0x120 ', 'CALL26 cancel_delayed_work_sync',
                   'add x0, x19, #0x1a8 ', 'CALL26 cancel_work_sync', 'CALL26 sysfs_remove_link',
                   'CALL26 device_remove_file', 'CALL26 device_unregister',
                   'cbz w8, 148af4 ', '148bf4:', 'brk #0x800 ', 'b 148af4 ')
    require(unregister.count('CALL26 device_remove_file') == 8, 'review MMS attribute teardown')
    for name in ('ic_debug_gauge_get_reg_info', 'oplus_mms_gauge_get_reg_info', 'oplus_mms_item_update'):
        require(not re.search(r'CALL26 (?:__rcu_read_lock|get_device|kref_get|refcount_inc)',
                              function_body(code, name)), 'review gauge reader retention')
    check_sequence(function_body(code, 'oplus_chg_wls_driver_shutdown'),
                   'ldr w8, [x0, #6484]', 'cmp w8, #0x7 ', 'b.ne 7b71c ',
                   'mov w1, wzr', 'bl 8c064 <oplus_chg_wls_set_trx_enable>')
    trx = function_body(code, 'oplus_chg_wls_set_trx_enable')
    check_sequence(trx, 'mov x20, x0 ', 'tbz w1, #0, 8c0cc ', 'ldr w8, [x20, #6484]',
                   '8c144:', 'add x0, x20, #0x188 ', 'CALL26 cancel_delayed_work_sync',
                   '8c334:', 'add x0, x20, #0x210 ', 'CALL26 cancel_delayed_work_sync',
                   '8c480:', 'add x0, x20, #0x188 ', 'CALL26 cancel_delayed_work_sync')
    require(trx.count('CALL26 cancel_delayed_work_sync') == 3, 'review wireless shutdown targets')
    # The selector is read separately for removal and publication. There is
    # no implication that the RCU read section covers the later payload copy.
    check_sequence(function_body(code, 'func_id_store'), 'CALL26 kstrtoint',
                   'cbz w0, e386c ', 'ldr w8, [sp, #4]', 'str w8, [x20, #568]')
    check_sequence(function_body(code, 'oplus_chg_ic_overwrite_support'), 'mov w0, #0x1 ', 'ret')
    check_sequence(body_at(code, 0xe391c, 'overwrite_store'),
                   'e3978:', 'ldr w9, [x26, #568]', 'CALL26 mutex_unlock',
                   'CALL26 devm_kmalloc', 'ldr w8, [x26, #568]', 'str w8, [x0], #28',
                   'CALL26 memcpy', 'CALL26 mutex_lock', 'stlr x23, [x20]')
    check_sequence(function_body(code, 'oplus_chg_ic_get_overwrite_data'),
                   'CALL26 __rcu_read_lock', 'sub x19, x9, #0x8 ', 'CALL26 __rcu_read_unlock',
                   'mov x0, x19')
    check_sequence(function_body(code, 'oplus_mms_gauge_probe'),
                   'str x21, [x19, #200]!', 'ADD_ABS_LO12_NC .text+0x153620 ', 'str x8, [x19, #24]')
    check_sequence(function_body(code, 'oplus_mms_gauge_init_work'), 'mov x20, x0 ',
                   'CALL26 devm_oplus_mms_register', '1542c4:', 'ldur x0, [x20, #-200]',
                   'mov w1, #0x200 ', 'CALL26 devm_kmalloc', 'str x0, [x20, #5968]')
    check_sequence(function_body(code, 'oplus_mms_gauge_remove'),
                   'CALL26 oplus_mms_unsubscribe', '1533ec:', 'CALL26 devm_kfree')
    check_sequence(function_body(code, 'oplus_chg_wls_driver_probe'),
                   'ADD_ABS_LO12_NC .text+0x875e8 ', 'str x9, [x19, #5312]',
                   '7b3fc:', 'ldr x0, [x19, #6384]', 'CALL26 vote', '7b43c:', 'CALL26 queue_delayed_work_on')
    check_sequence(function_body(code, 'oplus_chg_wls_boot_quiet_clear_work'),
                   'ldr x0, [x0, #1096]', 'mov w2, wzr', 'CALL26 vote')
    remove = function_body(code, 'oplus_chg_wls_driver_remove')
    check_sequence(remove, 'ldr x0, [x20, #6384]', 'CALL26 destroy_votable',
                   'CALL26 destroy_workqueue', '7b6cc:', 'CALL26 devm_kfree')
    for path in (remove, function_body(code, 'oplus_chg_wls_driver_shutdown')):
        require(not re.search(r'(?:CALL|JUMP)26 (?:cancel_|flush_|drain_)[a-z_]*work', path),
                'review system queue teardown')
    check_sequence(function_body(code, 'oplus_chg_ic_debug_get_func'),
                   'cmp w1, #0x1ca ', 'b.eq e4270 ', 'ADD_ABS_LO12_NC .text+0xe5b8c ')
    check_sequence(function_body(code, 'ic_debug_gauge_get_reg_info'),
                   'blr x8', 'cbz x0, e5c28 ', 'CALL26 oplus_chg_ic_get_overwrite_data',
                   'cbnz x0, e5c48 ', 'blr x22', 'CALL26 oplus_chg_ic_debug_data_check',
                   'CALL26 oplus_chg_ic_get_item_data_size', 'csel w20, w0, w20, lt',
                   'sxtw x21, w20', 'CALL26 oplus_chg_ic_get_item_data_addr', 'CALL26 memcpy',
                   'b.lt e5bf8 ')
    check_sequence(function_body(code, 'oplus_mms_gauge_get_reg_info'),
                   'mov w1, #0x1ca ', 'CALL26 oplus_chg_ic_debug_get_func',
                   'ldr x1, [x19, #6168]', 'mov w2, #0x200 ', 'blr x8', 'cmn w0, #0x20c ',
                   'b.ne 15a008 ', 'mov w0, wzr', 'cmp w0, #0x200 ', 'strb wzr, [x8, #511]',
                   'cmp w0, #0x1 ', 'b.lt 15a02c ', 'strb wzr, [x8, w0, uxtw]',
                   'ldr x8, [x19, #6168]', 'str x8, [x20]')
    check_sequence(function_body(code, 'oplus_mms_item_update'),
                   'str xzr, [sp]', 'lsl x9, x9, #7', 'CALL26 mutex_lock', 'ldr x8, [x20, #24]',
                   'mov x1, sp', 'blr x8', '146cf8:', 'add x0, x20, #0x30 ', 'CALL26 mutex_unlock',
                   'CALL26 _raw_write_lock', 'ldr x8, [sp]', 'str x8, [x20, #96]')
    check_sequence(function_body(code, 'oplus_mms_get_item_data'),
                   'CALL26 oplus_mms_item_update', 'CALL26 _raw_read_lock', 'ldr x8, [x19, #96]',
                   'str x8, [x21]', 'CALL26 _raw_read_unlock', 'mov w0, wzr')
    for name, site in (('oplus_gauge_deep_track_work', '176098:'),
                       ('oplus_gauge_sub_deep_track_work', '1765ec:'),
                       ('oplus_chg_track_get_gauge_status', '19d398:')):
        check_sequence(function_body(code, name), 'mov w1, #0x14 ', 'mov w3, #0x1 ', site,
                       'CALL26 oplus_mms_get_item_data', 'cbnz w0,', 'cbz x', 'ldrb w',
                       'cbz w', 'CALL26 scnprintf')
    check_sequence(function_body(code, 'oplus_chg_track_get_gauge_status'),
                   '19d3d4:', 'CALL26 scnprintf', 'mov w2, #0x200 ', 'CALL26 __kfifo_in')
    table = constants[0xef82:0xef82+500]
    check_sequence(function_body(code, 'oplus_chg_vg_init'),
                   'CALL26 of_property_read_variable_u32_array', '116d60:', 'tbnz w0, #31, 116fc4 ',
                   'ldr x0, [x8, #16]', 'ldr w1, [x8, #24]', 'CALL26 oplus_chg_ic_func_table_sort',
                   'add x28, x28, #0x38 ')
    check_sequence(function_body(code, 'oplus_chg_ic_func_table_sort'), 'bl e059c <quicksort>')
    check_sequence(function_body(code, 'oplus_chg_ic_func_check_support_by_table'),
                   'ldr w11, [x0, w10, sxtw #2]', 'cmp w11, w2 ', 'b.eq e07bc ')
    check_sequence(function_body(code, 'oplus_sm8350_get_reg_info'),
                   'mov w23, w2 ', 'ldr w20, [x8, #528]', 'cmp w20, w23 ', 'b.ge 1c6230 ',
                   'sxtw x2, w20 ', 'CALL26 memcpy')
    require(len(table) == 500, 'gauge dispatch table')
    check_sequence(function_body(code, 'oplus_gauge_register_work'),
                   'add x1, sp, #0x18 ', 'ADD_ABS_LO12_NC .text+0x1c3504 ',
                   'str x8, [sp, #232]', 'CALL26 devm_oplus_chg_ic_register')
    check_sequence(function_body(code, 'oplus_sm8350_ic_register'),
                   '1c1094:', 'add x1, sp, #0x38 ', 'str x9, [sp, #264]',
                   'CALL26 devm_oplus_chg_ic_register', 'ADD_ABS_LO12_NC .text+0x1c3504 ', 'b 1c1094 ')
    check_sequence(function_body(code, 'oplus_chg_8350_gauge_get_func'),
                   'ldrb w8, [x0, #224]', 'tbnz w8, #0, 1c3544 ', 'cmp w3, #0x1f3 ',
                   'ADD_ABS_LO12_NC .rodata+0xef82 ', 'adr x10, 1c3538 ', 'ldrb w11, [x9, x8]',
                   'add x10, x10, x11, lsl #2', 'br x10')
    for number, branch, caller, reg in (
            (433, 0x1c3838, 'batt_num', 21), (439, 0x1c3850, 'bcc_prams', 21), (458, 0x1c3748, 'reg_info', 27),
            (460, 0x1c37b4, 'battinfo_sn', 22), (465, 0x1c3760, 'sili_simulate_term_volt', 21),
            (472, 0x1c38c8, 'sili_lifetime_info', 28), (499, 0x1c38f8, 'gauge_r_info', 27)):
        require(0x1c3538 + 4 * table[number] == branch, 'gauge branch ' + caller)
        body = function_body(code, 'oplus_chg_vg_get_' + caller)
        check_sequence(body, f'mov w2, #{number:#x} ', 'CALL26 oplus_chg_ic_func_check_support_by_table',
                       f'mov w1, #{number:#x} ')
        if number in (458, 472, 499):
            left = 27 if number == 472 else 26
            check_sequence(body, 'add w20, w0, w20 ', 'CALL26 oplus_chg_ic_func_check_support_by_table',
                           f'subs w{left}, w19, w20 ', 'b.le ', 'CALL26 oplus_chg_ic_debug_get_func',
                           f'mov w2, w{left} ', 'blr x8', 'cmn w0, #0x20c ', 'b.eq ',
                           f'sxtw x1, w{left} ', 'CALL26 snprintf', 'mov w20, w19 ')
        setup = (f'add x{reg}, x21, w20, sxtw',) if number in (458, 472, 499) else ()
        check_sequence(body, f'mov w1, #{number:#x} ', 'CALL26 oplus_chg_ic_debug_get_func',
                       *setup, f'mov x1, x{reg} ', 'blr x8')
    check_sequence(function_body(code, 'oplus_mms_gauge_sili_term_volt_effect_check_work'),
                   'mov w1, #0x1d1 ', 'CALL26 oplus_chg_ic_debug_get_func', 'add x1, sp, #0x4 ', 'blr x8')


def alternate_trace(driver, code):
    check_gauge_dispatch(driver, code)
    data = re.search(r'\]\s+\.data\s+PROGBITS\s+\w+\s+(\w+)\s+(\w+)',
                     command('readelf', '-WS', str(driver)))
    require(data and int(data[2], 16) >= 0x4904 and
            struct.unpack_from('<I', driver.read_bytes(), int(data[1], 16) + 0x4900)[0] == 3000,
            'wireless initial retry budget')
    image = driver.read_bytes()
    require([struct.unpack_from('<I', image, int(data[1], 16) + slot - 24)[0]
             for slot in (0xf78, 0x1f90, 0x2110)] == [16, 1, 3], 'dual channel MMS items')
    # Connect DT presence, the per-device flag and the alternate cache in this build.
    strings = command('readelf', '-p', '.rodata.str1.1', str(driver))
    require(re.search(r'\[\s*eabb3\]\s+oplus,soccp_support\s*$', strings, re.M), 'selector property')
    check_sequence(function_body(code, 'oplus_chg_parse_custom_dt'),
                   'mov x20, x0 ', 'mov w24, #0x16b5 ', 'add x23, x20, x24 ',
                   'ADD_ABS_LO12_NC .rodata.str1.1+0xeabb3 ', 'mov x0, x19 ',
                   'CALL26 of_find_property ', 'cmp x0, #0x0 ', 'cset w8, ne ',
                   'strb w8, [x23, #2]')
    probe = function_body(code, 'battery_chg_probe')
    check_sequence(probe, 'mov x8, #0x87 ', 'movk x8, #0x301, lsl #32', 'str x8, [x0, #264]',
                   'mov w8, #0x300 ', 'str w8, [x0, #272]', 'str x0, [x19, #256]',
                   '<oplus_chg_parse_custom_dt>')
    check_sequence(function_body(code, 'oplus_chg_8350_get_icl'),
                   'mov w23, #0x16b7 ', 'ldrb w8, [x20, x23]', 'cmp w8, #0x1 ', 'b.ne 1ce768 ',
                   'mov x9, #0x800a ', 'ldr w10, [x20, #268]', 'mov x8, #0x500000000 ',
                   'stur x8, [sp, #12]', 'str w10, [sp, #8]', 'b 1ce784 ',
                   'ldr w8, [x20, #668]', 'mov w2, #0x18 ', '<battery_chg_write>',
                   'ldrb w8, [x20, x23]', 'cmp w8, #0x1 ', 'b.ne 1ce7e8 ',
                   'ldr x8, [x20, #256]', 'add x8, x8, #0x14 ', 'b 1ce7f0 ',
                   'ldr x8, [x20, #656]', 'ldr w8, [x8]')
    rx = function_body(code, 'battery_chg_callback')
    check_sequence(rx, 'cmp w9, #0x301 ', 'b.ne 1bd4b4 ', 'cmp x2, #0x18 ', 'b.ne 1bd75c ',
                   'ldr w5, [x1, #20]', 'cbz w5, 1bd938 ', '1bd938: ', 'ldr w8, [x1, #12]',
                   'ldr w9, [x0, #264]', 'cmp w8, w9 ', 'b.cs 1bd578 ', 'ldr x9, [x0, #256]',
                   'b 1bd9a8 ', '1bd9a8: ', 'ldr w10, [x1, #16]', 'str w10, [x9, x8, lsl #2]',
                   'b 1bd584 ')
    return dict(selector='oplus,soccp_support', flag_offset=0x16b7, get_opcode=0x301,
                index=5, entries=135, cache_pointer_offset=256, usb_cache_pointer_offset=656,
                shared_completion=True, active_branch_verified=False)


def transport_trace(driver, code):
    probe = function_body(code, 'battery_chg_probe')
    check_sequence(probe, 'mov w8, #0x800a ', 'add x1, sp, #0x10 ', 'str w8, [sp, #24]',
                   'ADD_ABS_LO12_NC .text+0x1bceb0 ', 'stp x19, x8, [sp, #32]',
                   'CALL26 pmic_glink_register_client')
    glink = driver.with_name('pmic_glink.ko')
    transport = command('objdump', '-dr', str(glink))
    check_sequence(function_body(transport, 'pmic_glink_probe'),
                   '604:', 'mov w2, #0x1 ', 'CALL26 alloc_workqueue', 'str x0, [x19, #280]')
    check_sequence(function_body(transport, 'pmic_glink_rpmsg_probe'),
                   '1018:', 'str x22, [x19, #152]', 'str x19, [x22]', 'str w8, [x21, #16]',
                   'CALL26 up_write', '1028:', 'system_wq', 'sub x2, x21, #0x48 ',
                   'CALL26 queue_work_on', '1048:', 'ldr x0, [x8]', '1054:', 'mov w0, wzr')
    detach = function_body(transport, 'pmic_glink_rpmsg_remove')
    check_sequence(detach, '1108:', 'CALL26 down_write', 'str wzr, [x21, #16]',
                   'str xzr, [x22]', 'CALL26 up_write')
    require(not re.search(r'CALL26 (?:cancel_work_sync|flush_work|flush_scheduled_work)\b',
                          detach), 'review RPMsg init work shutdown')
    check_sequence(function_body(transport, 'pmic_glink_rpmsg_callback'),
                   '1208:', 'ldr x1, [x23, #280]', 'add x2, x23, #0xb8 ',
                   'CALL26 queue_work_on', '1218:', 'mov w0, wzr')
    check_sequence(function_body(transport, 'pmic_glink_init_work'),
                   'cd0:', 'CALL26 mutex_lock', 'ldr x8, [x23, #16]', 'mov w1, #0x1 ',
                   'd08:', 'blr x8', 'CALL26 mutex_unlock', 'd50:', 'tbnz w8, #0, d74 ',
                   'CALL26 of_platform_populate', 'tbnz w0, #31, d8c ', 'strb w8, [x19, #96]')
    remove = function_body(transport, 'pmic_glink_remove')
    check_sequence(remove, 'CALL26 __flush_workqueue', 'CALL26 destroy_workqueue',
                   'CALL26 idr_destroy', 'CALL26 of_platform_depopulate')
    require(not re.search(r'CALL26 (?:cancel_work_sync|flush_work|flush_scheduled_work)\b',
                          remove), 'review GLINK init drain')
    pointers = pointer_table(command('readelf', '-Wr', str(glink)))
    require(pointers.get(('.data', 0x200)) == ('.text', 0x1174), 'RPMsg callback')
    require(re.search(r'\[\s*1fa\]\s+qcom,pmic-glink-channel\s*$',
                      command('readelf', '-p', '.rodata.str1.1', str(glink)), re.M), 'channel property')
    check_sequence(function_body(transport, 'cleanup_module'),
                   '18:', 'CALL26 unregister_rpmsg_driver', '24:', 'CALL26 platform_driver_unregister')
    check_sequence(function_body(transport, 'pmic_glink_remove'),
                   'a1c:', 'CALL26 __flush_workqueue', 'CALL26 destroy_workqueue',
                   'CALL26 idr_destroy', 'CALL26 of_platform_depopulate', 'a44:', 'CALL26 mutex_lock',
                   'a8c:', 'CALL26 __list_del_entry_valid')
    check_sequence(function_body(transport, 'pmic_glink_rpmsg_probe'),
                   'fc0:', 'CALL26 mutex_lock', 'CALL26 strcmp', 'ffc:', 'CALL26 mutex_unlock',
                   'cbz x22, 1078 ', 'CALL26 down_write', '1018:', 'str x22, [x19, #152]',
                   '101c:', 'str x19, [x22]',
                   'CALL26 up_write', '1038:', 'CALL26 queue_work_on')
    check_sequence(function_body(transport, 'pmic_glink_rpmsg_remove'),
                   '10bc:', 'CALL26 mutex_lock', 'b.eq 1148 ', 'CALL26 strcmp',
                   '10f8:', 'CALL26 mutex_unlock', 'CALL26 down_write',
                   '1114:', 'str xzr, [x22]', 'CALL26 up_write',
                   '1148:', 'CALL26 mutex_unlock', 'CALL26 _printk', 'b 1134 ')
    check_sequence(function_body(transport, 'pmic_glink_rpmsg_callback'),
                   '118c:', 'cmp w2, #0xb ', 'b.ls 123c ', '119c:', 'ldr x23, [x0, #152]',
                   'CALL26 __kmalloc', 'cbz x0, 1220 ', 'CALL26 memcpy',
                   '1208:', 'ldr x1, [x23, #280]', '1214:', 'CALL26 queue_work_on',
                   '1218:', 'mov w0, wzr', '1220:', 'mov w0, #0xfffffff4 ',
                   '1254:', 'mov w0, #0xffffffea ')
    check_sequence(function_body(transport, 'init_module'), '.data+0x138 ', 'CALL26 __register_rpmsg_driver')
    check_sequence(function_body(transport, 'pmic_glink_probe'), '.rodata.str1.1+0x1fa ',
                   'add x2, x19, #0x18 ', 'CALL26 of_property_read_string ',
                   'ADD_ABS_LO12_NC .text+0xacc ', 'str x9, [x19, #208]')
    check_sequence(function_body(transport, 'pmic_glink_register_client'),
                   'mov x21, x1 ', 'ldr w8, [x21, #8]', 'ldp x10, x9, [x21, #16]',
                   'str w8, [x20, #16]', 'stp x10, x9, [x20, #72]', 'ldr w2, [x20, #16]',
                   'add w3, w2, #0x1 ', 'CALL26 idr_alloc')
    check_sequence(function_body(transport, 'pmic_glink_rpmsg_probe'),
                   'sub x8, x21, #0x118 ', 'ldr x1, [x8]', 'CALL26 strcmp ',
                   'sub x22, x21, #0x130 ', 'str x22, [x19, #152]')
    check_sequence(function_body(transport, 'pmic_glink_rpmsg_callback'),
                   'cmp w2, #0xb ', 'b.ls 123c ', 'ldr x23, [x0, #152]', 'str x21, [x0, #16]',
                   'add x0, x0, #0x18 ', 'CALL26 memcpy ', 'add x2, x23, #0xb8 ',
                   'CALL26 queue_work_on', '1218:', 'mov w0, wzr')
    check_sequence(function_body(transport, 'pmic_glink_rx_work'),
                   'ldr w1, [x28, #24]!', 'CALL26 idr_find ', 'mov x27, x0 ',
                   'ldr x8, [x27, #80]', 'ldp x0, x8, [x27, #72]', 'mov x1, x28 ',
                   'ldr x2, [x21, #16]', 'blr x8')
    check_sequence(function_body(transport, 'pmic_glink_rpmsg_callback'),
                   'ldr x21, [x23, #296]', 'add x22, x23, #0x120 ', 'CALL26 __list_add_valid',
                   'str x19, [x23, #296]', 'stp x22, x21, [x19]', 'str x19, [x21]',
                   'CALL26 _raw_spin_unlock_irqrestore', 'CALL26 queue_work_on')
    check_sequence(function_body(transport, 'pmic_glink_rx_work'),
                   'ldr x21, [x26, #104]!', 'cmp x24, x26 ', 'ldr x24, [x21]',
                   'CALL26 _raw_spin_unlock_irqrestore', 'CALL26 mutex_lock', 'CALL26 idr_find',
                   'CALL26 mutex_unlock', 'blr x8 ', 'CALL26 _raw_spin_lock_irqsave',
                   'CALL26 __list_del_entry_valid', 'ldp x9, x8, [x21]', 'str x8, [x9, #8]',
                   'str x9, [x8]', 'b b24 ')
    check_sequence(function_body(transport, 'pmic_glink_rpmsg_callback'),
                   'CALL26 _raw_spin_unlock_irqrestore', 'ldr x1, [x23, #280]',
                   'add x2, x23, #0xb8 ', 'mov w0, #0x20 ', 'CALL26 queue_work_on',
                   'mov w0, wzr ', 'b 1224 ')
    check_sequence(function_body(transport, 'pmic_glink_rpmsg_remove'),
                   '1108:', 'CALL26 down_write', 'str wzr, [x21, #16]',
                   'str xzr, [x22]', 'CALL26 up_write')
    check_sequence(function_body(transport, 'pmic_glink_remove'),
                   'ldr x0, [x21, #280]', 'CALL26 __flush_workqueue',
                   'ldr x0, [x21, #280]', 'CALL26 destroy_workqueue', 'CALL26 idr_destroy',
                   'CALL26 of_platform_depopulate', 'CALL26 mutex_lock',
                   'CALL26 __list_del_entry_valid')
    return dict(channel_property='qcom,pmic-glink-channel', client_owner=0x800a,
                receive_path=['pmic_glink_rpmsg_callback', 'pmic_glink_rx_work', 'idr_find',
                              'battery_chg_callback'], remote_firmware_verified=False,
                physical_current_source_verified=False)


def check_rx106_binding(data, code):
    """Keep probe, online gating and both layers of function 106 observable."""
    check_sequence(function_body(code, 'oplus_chg_wls_driver_probe'),
                   'ADD_ABS_LO12_NC .text+0x8263c ', 'str x8, [x19, #552]',
                   'ADD_ABS_LO12_NC .text+0x872bc ', 'str x9, [x19, #4904]')
    check_sequence(function_body(code, 'oplus_chg_wls_connect_work'),
                   'mov x19, x0 ', 'ADR_PREL_PG_HI21 system_wq', 'add x2, x19, #0x198 ',
                   'CALL26 queue_delayed_work_on', 'sub x8, x19, #0x118 ',
                   'sub x2, x19, #0x110 ', 'ldr x1, [x8]', 'CALL26 queue_delayed_work_on',
                   'add x0, x19, #0x198 ', 'CALL26 cancel_delayed_work_sync',
                   'sub x0, x19, #0x110 ', 'CALL26 cancel_delayed_work_sync')
    check_sequence(function_body(code, 'oplus_chg_wls_data_update_work'),
                   'ADR_PREL_PG_HI21 system_wq', 'mov x2, x19 ', 'mov w3, #0x7d ',
                   'CALL26 queue_delayed_work_on')
    check_sequence(function_body(code, 'oplus_chg_wls_epp_iout_too_small_check_work'),
                   '#0x110 ', 'CALL26 cancel_delayed_work ', 'ADR_PREL_PG_HI21 system_wq',
                   'CALL26 queue_delayed_work_on')
    check_sequence(function_body(code, 'p9415_driver_probe'),
                   '.text+0x232620 ', '#376]', '.text+0x232698 ', '#512]',
                   '.text+0x23295c ', '#648]', '.text+0x232bd0 ', '#784]')
    check_sequence(function_body(code, 'p9415_connect_work'),
                   'mov x19, x0 ', 'add x0, x19, #0x88 ', 'CALL26 cancel_delayed_work_sync',
                   'ADR_PREL_PG_HI21 system_wq', 'add x2, x19, #0x88 ', 'CALL26 queue_delayed_work_on')
    wireless = function_body(code, 'oplus_chg_wls_driver_remove')
    receiver = function_body(code, 'p9415_driver_remove')
    check_sequence(wireless, 'CALL26 hrtimer_cancel', 'ldr x1, [x20, #6424]', 'CALL26 devm_kfree',
                   'ldr x1, [x20, #6408]', 'CALL26 devm_kfree', 'ldr x0, [x20, #248]',
                   'CALL26 destroy_workqueue', 'CALL26 devm_kfree')
    check_sequence(function_body(code, 'p9415_driver_probe'), 'mov w1, #0x3c0 ',
                   'CALL26 devm_kmalloc', 'mov x19, x0 ', 'str x22, [x0, #8]',
                   'str x19, [x20, #184]', 'CALL26 devm_oplus_chg_ic_register',
                   'str x0, [x19, #16]')
    check_sequence(receiver, 'ldr x20, [x0, #184]', 'CALL26 disable_irq', 'CALL26 disable_irq',
                   'CALL26 devm_oplus_chg_ic_unregister', 'str xzr, [x19, #184]')
    check_sequence(wireless, 'CALL26 oplus_chg_unreg_mutual_notifier',
                   *(['CALL26 oplus_mms_unsubscribe'] * 4), 'CALL26 misc_deregister')
    check_sequence(function_body(code, 'oplus_chg_unreg_mutual_notifier'),
                   'CALL26 mutex_lock', 'CALL26 __list_del_entry_valid',
                   'CALL26 mutex_unlock', 'CALL26 atomic_notifier_chain_unregister')
    unsubscribe = function_body(code, 'oplus_mms_unsubscribe')
    check_sequence(unsubscribe, 'CALL26 _raw_spin_lock', 'CALL26 __list_del_entry_valid',
                   'CALL26 _raw_spin_unlock', 'CALL26 synchronize_rcu', 'CALL26 kfree')
    check_sequence(function_body(code, 'p9415_driver_probe'),
                   'CALL26 devm_oplus_chg_ic_register', 'str x0, [x19, #16]',
                   'CALL26 devm_request_threaded_irq', 'CALL26 devm_request_threaded_irq',
                   'ldp x0, x1, [x19, #8]', 'CALL26 devm_oplus_chg_ic_unregister',
                   'b.lt 231c04 ')
    check_sequence(function_body(code, 'p9415_driver_probe'),
                   'ADD_ABS_LO12_NC .text+0x236c74 ', 'str w1, [x19, #52]',
                   'CALL26 devm_request_threaded_irq', 'tbnz w0, #31, 231d14 ',
                   'ADD_ABS_LO12_NC .text+0x236d04 ', 'str w1, [x19, #44]',
                   'CALL26 devm_request_threaded_irq', 'tbnz w0, #31, 231ddc ')
    check_sequence(function_body(code, 'p9415_driver_probe'), 'add x2, x19, #0x1e8 ',
                   'CALL26 queue_delayed_work_on', 'str x19, [x9]',
                   'LDST64_ABS_LO12_NC .bss+0x19e80 ')
    check_sequence(function_body(code, 'p9415_init'), 'LDST64_ABS_LO12_NC .bss+0x19e80 ',
                   'strb w9, [x0, #224]', 'cbz x8, 232db4 ', 'add x2, x8, #0x1e8 ',
                   'CALL26 queue_delayed_work_on', 'LDST64_ABS_LO12_NC .bss+0x19e80 ',
                   'mov w3, #0x7d ', 'add x2, x8, #0x160 ', 'CALL26 queue_delayed_work_on')
    check_sequence(function_body(code, 'p9415_connect_check'), 'ldr x8, [x0, #8]',
                   'ldr x8, [x8, #152]', 'add x2, x8, #0x1e8 ', 'CALL26 queue_delayed_work_on')
    require(len(re.findall(r'LDST64_ABS_LO12_NC\s+\.bss\+0x19e80\b', code)) == 3,
            'review receiver owner slot references')
    unregister = function_body(code, 'devm_oplus_chg_ic_unregister')
    release = function_body(code, 'devm_oplus_chg_ic_release')
    check_sequence(unregister, 'ADD_ABS_LO12_NC .text+0xe3250 ',
                   'ADD_ABS_LO12_NC .text+0xe3564 ', 'CALL26 devres_destroy',
                   'cbz w0, e351c ', 'brk #0x800 ', 'e351c:', 'ret')
    check_sequence(release, 'CALL26 mutex_lock', 'CALL26 synchronize_rcu',
                   'CALL26 devm_kfree', 'CALL26 device_destroy', 'CALL26 ida_free')
    check_sequence(function_body(code, 'p9415_connect_work'), 'add x0, x19, #0x88 ',
                   'CALL26 cancel_delayed_work_sync', 'mov w0, #0x1f4 ',
                   'CALL26 round_jiffies_relative', 'add x2, x19, #0x88 ',
                   'CALL26 queue_delayed_work_on')
    for path in (receiver, unregister, release, function_body(code, 'p9415_shutdown'),
                 function_body(code, 'p9415_exit'), function_body(code, 'p9415_driver_probe')):
        require(not re.search(r'(?:CALL|JUMP)26 (?:cancel_|flush_work|flush_delayed_work|drain_workqueue|destroy_workqueue)',
                              path), 'review direct P9415 work cleanup')
    check_sequence(function_body(code, 'p9415_event_work'),
                   'sub x8, x0, #0x150 ', 'ldr x8, [x8]', 'ldrb w8, [x8, #224]',
                   'tbz w8, #0, 232648 ', 'sub x0, x0, #0x160 ', 'bl 236d90 ')
    check_sequence(function_body(code, 'p9415_check_event_work'),
                   'mov x19, x0 ', 'CALL26 msleep', 'bl 236d90 ', 'mov x2, x19 ',
                   'mov w3, #0xfa ', 'CALL26 queue_delayed_work_on')
    check_sequence(function_body(code, 'p9415_check_ldo_on_work'),
                   'bl 236d90 ', 'bl 235dbc ', 'CALL26 oplus_chg_ic_virq_trigger')
    for handler, offset in (('event', 0x160), ('connect', 0x1e8)):
        check_sequence(function_body(code, f'p9415_{handler}_handler'),
                       'ADR_PREL_PG_HI21 system_wq', f'add x2, x1, #{offset:#x} ',
                       'CALL26 queue_delayed_work_on')
    check_sequence(receiver, 'ldr w0, [x20, #44]', 'CALL26 disable_irq',
                   'ldr w0, [x20, #52]', 'CALL26 disable_irq')
    check_sequence(receiver, 'ldp x0, x1, [x20, #8]', 'CALL26 devm_oplus_chg_ic_unregister',
                   'str xzr, [x19, #184]')
    check_sequence(function_body(code, 'devm_oplus_chg_ic_register'),
                   'ADD_ABS_LO12_NC .text+0xe3250 ', 'CALL26 __devres_alloc_node',
                   'mov x21, x0 ', 'bl e22cc ', 'str x0, [x21]', 'CALL26 devres_add')
    check_sequence(function_body(code, 'devm_oplus_chg_ic_match'),
                   'ldr x8, [x1]', 'ldr x9, [x2]', 'cmp x8, x9 ', 'cset w0, eq ')
    unregister = function_body(code, 'devm_oplus_chg_ic_unregister')
    check_sequence(unregister, 'ADD_ABS_LO12_NC .text+0xe3250 ',
                   'ADD_ABS_LO12_NC .text+0xe3564 ', 'CALL26 devres_destroy',
                   'cbz w0, e351c ', 'brk #0x800 ', 'e351c:', 'ret')
    # The release callback is passed as a key. Do not infer that it runs.
    release = function_body(code, 'devm_oplus_chg_ic_release')
    check_sequence(release, 'CALL26 synchronize_rcu', 'CALL26 devm_kfree',
                   'CALL26 device_remove_file', 'CALL26 device_destroy', 'CALL26 kfree')
    for body in (unsubscribe, unregister, release):
        require(not re.search(r'(?:CALL|JUMP)26 (?:cancel_|flush_)[a-z_]*work', body),
                'review indirect wireless work cleanup')
    require('CALL26 cancel_delayed_work_sync' not in wireless + receiver,
            'review changed wireless removal synchronization')
    check_sequence(body_at(code, 0xe391c, 'overwrite_store'), 'CALL26 oplus_chg_ic_overwrite_support',
                   'CALL26 mutex_lock', 'ldr w9, [x26, #568]', 'CALL26 __list_del_entry_valid',
                   'CALL26 synchronize_rcu', 'CALL26 devm_kfree', 'CALL26 mutex_unlock',
                   'CALL26 oplus_chg_ic_debug_data_check', 'CALL26 devm_kmalloc',
                   'ldr w8, [x26, #568]', 'CALL26 memcpy', 'CALL26 mutex_lock',
                   'CALL26 __list_add_valid', 'stlr x23, [x20]', 'CALL26 mutex_unlock')
    check_sequence(body_at(code, 0xe3c4c, 'clean_overwrite_store'), 'CALL26 mutex_lock',
                   'CALL26 __list_del_entry_valid', 'CALL26 synchronize_rcu',
                   'CALL26 devm_kfree', 'CALL26 mutex_unlock')
    require([jump(data, 0x8e20, 2, i, 0xe42b8) for i in (1, 129)] == [0xe42b8, 0xe5290]
            and jump(data, 0x19e58, 1, 129, 0x232400) == 0x232494, 'P9415 producer slots')
    check_sequence(function_body(code, 'oplus_chg_ic_debug_get_func'),
                   'ADD_ABS_LO12_NC .text+0xeaef0 ', 'ADD_ABS_LO12_NC .text+0xecb10 ')
    for method, selector in (('init', 1), ('rx_check_connect', 129)):
        wrapper = function_body(code, 'ic_auto_debug_oplus_ic_func_' + method)
        check_sequence(wrapper, 'ldr x8, [x0, #280]', f'mov w1, #{selector:#x} ',
                       'blr x8 ', 'cbz x0, ', 'mov x8, x0 ', 'mov x0, x19 ', 'blr x8 ')
        require('CALL26 ' not in wrapper, 'review IC producer synchronization')
    check_sequence(body_at(code, 0x2323cc, 'oplus_chg_get_func'),
                   'cmp w1, #0x2 ', 'b.cc 23240c ', 'ldrb w8, [x0, #224]',
                   'tbnz w8, #0, 23240c ', 'ADD_ABS_LO12_NC .text+0x232d60 ',
                   'br x10 ', 'ADD_ABS_LO12_NC .text+0x235cd8 ')
    require(jump(data, 0x8e20, 2, 106, 0xe42b8) == 0xe4564 and
            [jump(data, 0x19e58, 1, i, 0x232400) for i in (0, 1)] == [0x232438, 0x232400],
            'RX debug and lifecycle selectors')
    check_sequence(function_body(code, 'p9415_driver_probe'), 'CALL26 __devm_regmap_init_i2c',
                   'ADR_PREL_PG_HI21 .text+0x2323cc', 'ADD_ABS_LO12_NC .text+0x2323cc',
                   'str x8, [sp, #224]', '<devm_oplus_chg_ic_register>', 'str x0, [x19, #16]',
                   'cbz x0, 231ba0 ', 'CALL26 devm_request_threaded_irq', 'tbnz w0, #31, 231d14 ',
                   'CALL26 devm_request_threaded_irq', 'tbnz w0, #31, 231ddc ',
                   '<devm_oplus_chg_ic_unregister>', 'CALL26 queue_delayed_work_on',
                   'ADR_PREL_PG_HI21 .bss+0x19e80', 'str x19, [x9]')
    # Compare the three entry slots with the separate state and exit dispatches.
    sm = function_body(code, 'oplus_chg_wls_rx_sm')
    check_sequence(sm, 'mov w8, #0x1930', 'ldrb w9, [x0, x8]', 'tbz w9, #0, 81c14 ',
                   'mov x19, x0', 'ldr w8, [x19, #6208]', 'ldr w9, [x19, #6216]', 'b.ne 81c30 ',
                   'ldr x8, [x8, #8]', '81c30:', 'ldr w9, [x19, #6212]', 'b.ne 81c80 ',
                   'ldr x8, [x8, #16]', '81c5c:', 'sub x0, x19, #0x100', 'blr x8',
                   '81c80:', 'cmp w9, #0xb', 'mov w8, #0x18 ', 'umull x8, w9, w8',
                   'ADD_ABS_LO12_NC oplus_chg_wls_rx_state_handler', 'ldr x8, [x9, x8]',
                   'cbnz x8, 81c5c ')
    require('CALL26 mutex_lock' not in sm, 'review wireless state dispatch lock')
    check_sequence(function_body(code, 'oplus_chg_wls_driver_probe'),
                   'ADD_ABS_LO12_NC .text+0x840f0', 'str x8, [x19, #960]',
                   'ADD_ABS_LO12_NC .text+0x87388', 'str x9, [x19, #5176]')
    # Check the five observed outer paths. This cannot exclude an indirect lock.
    sites = ('6dcc0', '6e338', '6ebe8', '84180', '87430')
    reader = 'oplus_chg_wls_rx_get_iout'
    require(tuple(re.findall(r'^ +([0-9a-f]+):.*?bl\s+1335fc <' + reader + '>', code, re.M))
            == sites, 'wireless current callers')
    callers = ['rx_enter_state_epp', 'rx_enter_state_epp_plus', 'rx_enter_state_fast',
               'data_update_work', 'epp_iout_too_small_check_work']
    for suffix, pc in zip(callers, sites):
        body = function_body(code, 'oplus_chg_wls_' + suffix)
        check_sequence(body, pc + ':', '<' + reader + '>')
        require('CALL26 mutex_lock' not in body.split(pc + ':', 1)[0],
                'review outer RX mutex ' + suffix)
    for name in (reader, 'oplus_chg_vr_get_iout', 'ic_auto_debug_oplus_ic_func_rx_get_iout'):
        require(not re.search(r'CALL26 (?:mutex_lock|__rcu_read_lock|kref_get|refcount_inc)',
                              function_body(code, name)), 'review RX reader lifetime ' + name)
    check_sequence(function_body(code, 'oplus_chg_wls_data_update_work'), '84180:', '84544:',
                   'CALL26 mutex_lock', '<oplus_chg_wls_rx_set_vout_ms>', 'CALL26 mutex_unlock')
    # Multiple drivers use the same local symbol name. Anchor on the probe's relocation.
    start = code.find('00000000002323cc <oplus_chg_get_func>:')
    require(start >= 0, 'missing P9415 selector')
    check_sequence(' '.join(code[start:start+5000].split()), 'cmp w1, #0x2', 'b.cc 23240c ',
                   'ldrb w8, [x0, #224]', 'tbnz w8, #0, 23240c ', 'mov x0, xzr',
                   'ADR_PREL_PG_HI21 .text+0x232d60', 'br x10', 'ADR_PREL_PG_HI21 .text+0x232dcc')
    check_sequence(function_body(code, 'p9415_init'), 'ADR_PREL_PG_HI21 .bss+0x19e80',
                   'mov w9, #0x1 ', 'strb w9, [x0, #224]', 'cbz x8, 232db4 ',
                   'CALL26 queue_delayed_work_on', 'mov w3, #0x7d ', 'CALL26 queue_delayed_work_on')
    check_sequence(function_body(code, 'p9415_exit'), 'ldrb w8, [x0, #224]', 'cmp w8, #0x1',
                   'b.ne 232ddc ', 'strb wzr, [x0, #224]')
    check_sequence(function_body(code, 'oplus_chg_ic_debug_get_func'),
                   'ADR_PREL_PG_HI21 .rodata+0x8e20', 'adr x11, e42b8 ',
                   'ldrh w12, [x10, x9, lsl #1]', 'br x11',
                   'e4564: R_AARCH64_ADR_PREL_PG_HI21 .text+0xeb890')
    check_sequence(function_body(code, 'ic_auto_debug_oplus_ic_func_rx_get_iout'),
                   'ldr x8, [x0, #280]', 'mov w1, #0x6a ', 'blr x8', 'cbz x0, eb91c ',
                   'mov w1, #0x6a ', '<oplus_chg_ic_get_overwrite_data>', 'cbnz x0, eb93c ',
                   'eb8f4:', 'blr x21', 'eb91c:', 'mov w0, #0xfffffdf4',
                   'eb93c:', 'ldr w1, [x0, #24]', 'str x0, [x29, #24]', 'add x0, x0, #0x1c',
                   '<oplus_chg_ic_debug_data_check>', 'tbz w0, #0, eb970 ',
                   'ldr x8, [x29, #24]', 'mov w1, wzr', 'add x0, x8, #0x1c',
                   '<oplus_chg_ic_get_item_data>', 'mov w0, wzr',
                   'str w8, [x19]', 'b.lt eb8f4 ', 'b eb8f4 ')
    check_sequence(function_body(code, 'oplus_chg_ic_get_overwrite_data'),
                   'CALL26 __rcu_read_lock', 'add x8, x20, #0x240', 'cmp w10, w19',
                   'sub x19, x9, #0x8', 'CALL26 __rcu_read_unlock', 'mov x0, x19')
    check_sequence(function_body(code, 'oplus_chg_ic_get_item_data'), 'ldr w4, [x0, #8]',
                   'add x9, x0, #0xc', 'ldr w12, [x11, #4]', 'ldur x0, [x11, #12]')


def check_dc_consumers(data, code, probe, rx):
    """Pin the two direct wireless readers and the shared opcode 52 completion."""
    check_sequence(probe, '1b88e8:', '<init_debug_reg_proc>')
    check_sequence(function_body(code, 'init_debug_reg_proc'), 'ADR_PREL_PG_HI21 .rodata+0xfb90',
                   'mov w1, #0x1a4', 'CALL26 proc_create_data')
    # USB get stores a word before signalling. USB set only acknowledges.
    require([jump(data, 0xee38, 2, op-4, 0x1bcf1c) for op in (50, 51)] ==
            [0x1bd278, 0x1bcf1c], 'USB debug response dispatch')
    check_sequence(rx, 'mov w9, #0x2880', 'add x20, x0, x9', '1bcf1c:', 'cmp x2, #0x18',
                   'cbz w5, 1bd584 ', '1bd278:', 'cmp x2, #0x18', 'b.ne 1bd5d4 ',
                   'ldr w5, [x1, #20]', 'cbz w5, 1bd908 ', 'b.lt 1bd570 ',
                   '1bd570:', 'strb w8, [x20, #649]', '1bd578:', 'ldrb w8, [x20, #649]',
                   'b.ne 1bd58c ', '1bd584:', 'CALL26 complete', '1bd908:',
                   'ldr w8, [x1, #12]', 'ldr w9, [x0, #664]', 'b.cs 1bd578 ',
                   'ldr x9, [x0, #656]', 'b 1bd9a8 ', '1bd9a8:', 'ldr w10, [x1, #16]',
                   'str w10, [x9, x8, lsl #2]', 'b 1bd584 ')
    check_sequence(function_body(code, 'battery_chg_write'), 'mov w22, #0x2b09',
                   'CALL26 mutex_lock', 'strb wzr, [x19, x22]', 'CALL26 pmic_glink_write',
                   'CALL26 wait_for_completion_timeout', 'ldrb w8, [x19, x22]')
    # Host debug requests select different property arrays and opcodes by mode.
    check_sequence(function_body(code, 'proc_debug_reg_read'), 'mov w23, #0x16b7',
                   'cmp w8, #0x1', 'b.ne 1cafb8 ', 'ldr w10, [x22, #268]',
                   'mov x8, #0x1600000000', 'mov x8, #0x1b00000000', 'ldr w8, [x22, #668]',
                   '<battery_chg_write>', 'cbz w0, 1cb018 ', 'b.lt 1cb01c ',
                   'ldrb w8, [x22, x23]', 'mov w10, #0x58', 'mov w9, #0x6c',
                   'csel x9, x10, x9, ne', 'ldr w2, [x8, x9]', 'CALL26 sprintf',
                   '1cb0f4:', 'CALL26 _printk', 'b 1cb01c ')
    check_sequence(function_body(code, 'proc_debug_reg_write'), 'mov w8, #0x16b7',
                   'cmp w9, #0x1', 'b.ne 1cb338 ', 'ldr w10, [x20, #272]',
                   'mov x9, #0x1600000000', 'mov x9, #0x1b00000000',
                   'ldr w8, [x20, #672]', 'mov w2, #0x18', '<battery_chg_write>')
    # A literal 52 can be a byte offset into a cache, not the GLINK opcode.
    for name, reg in (('get_charger_type', 'w9'), ('get_otg_switch_status', 'w10')):
        check_sequence(function_body(code, 'oplus_chg_8350_' + name), f'mov {reg}, #0x34 ',
                       'csel x9, x10, x9, ne', 'ldr w8, [x8, x9]')
    check_sequence(function_body(code, 'wireless_fw_send_firmware'), 'mov x9, #0x800a ',
                   'movk x9, #0x1, lsl #32', 'mov w10, #0x41 ', 'str x9, [sp, #8]',
                   'str w10, [sp, #16]', 'mov w2, #0x90 ', 'CALL26 pmic_glink_write',
                   'mov w2, #0x90 ', 'CALL26 pmic_glink_write')
    for name in ('get_pdo_info_buffer', 'get_power_info_ext', 'get_emark_info'):
        check_sequence(function_body(code, 'oplus_chg_adsp_ufcs_' + name),
                       'mov x9, #0x5 ', 'movk x9, #0x1, lsl #16', 'stur x9, [sp, #12]',
                       '<ufcs_battery_chg_write>')
    check_sequence(function_body(code, 'oplus_chg_adsp_ufcs_verify_adapter'),
                   *('mov w8, #0x5 ', 'movk w8, #0x1, lsl #16', 'str w8, [sp, #20]',
                     '<ufcs_battery_chg_write>')*2)
    # These buffer APIs accept dynamic arguments, but not a caller-selected opcode.
    for name, low in (('oplus_get_pps_info_from_adsp', 4), ('oplus_get_bcc_parameters_from_adsp', 3)):
        check_sequence(function_body(code, name), f'mov x9, #0x{low} ', 'mov x8, #0x800a ',
                       'movk x9, #0x1, lsl #16', 'movk x9, #0x200, lsl #32',
                       'stp x8, x9, [sp, #8]', 'mov w2, #0x10 ', 'CALL26 pmic_glink_write')
    check_sequence(function_body(code, 'oem_read_buffer'), 'mov x9, #0x800a ',
                   'mov x8, #0x10000 ', 'movk x8, #0x200, lsl #32', 'stp x9, x8, [sp, #8]',
                   'mov w2, #0x10 ', 'CALL26 pmic_glink_write')
    check_sequence(function_body(code, 'ap_set_message_id'), 'mov x9, #0x800a ',
                   'mov w8, #0x6 ', 'movk w8, #0x1, lsl #16', 'stp w8, w1, [sp, #12]',
                   'str w2, [sp, #20]', 'mov w2, #0x14 ', 'CALL26 pmic_glink_write')
    check_sequence(function_body(code, 'oplus_ap_write_buffer'), 'add x24, sp, #0x4',
                   'mov x8, #0x800a ', 'add x0, x24, #0x10', 'mov w8, #0x8 ',
                   'movk w8, #0x1, lsl #16', 'stp w8, w20, [sp, #12]', 'CALL26 memcpy',
                   'mov w2, #0x214 ', 'CALL26 pmic_glink_write')
    # Property 8 is not globally unique. Normalize embedded work/class
    # pointers before attributing an opcode to a property.
    check_sequence(probe, 'movk x8, #0x301, lsl #32', 'str x8, [x0, #264]',
                   'movk x8, #0x30, lsl #32', 'str x8, [x19, #616]')
    check_sequence(function_body(code, 'oplus_plugin_irq_work'),
                   'mov x19, x0', 'sub x20, x0, #0xa20', 'ldrb w8, [x19, #3223]',
                   'cmp w8, #0x1', 'b.ne 1bb2f0 ', 'mov x8, #0x800000000 ',
                   'sub x9, x19, #0x914', 'b 1bb2f8 ', 'mov x8, #0xd00000000 ',
                   'sub x9, x19, #0x784', 'stur x8, [sp, #12]', 'ldr w9, [x9]',
                   'mov x0, x20', 'str w9, [sp, #8]', '<battery_chg_write>')
    check_sequence(function_body(code, 'oplus_chg_8350_get_charger_type'),
                   'ldr w10, [x19, #268]', 'mov x8, #0x800000000 ', 'stur x8, [sp, #12]',
                   'str w10, [sp, #8]', 'b 1c3218 ', 'mov x8, #0xd00000000 ',
                   'ldr w8, [x19, #668]', 'str w8, [sp, #8]', '<battery_chg_write>')
    check_sequence(function_body(code, 'moisture_detection_en_show'),
                   'mov x9, #0x800000000 ', 'stur x9, [sp, #12]', 'ldr w9, [x0, #388]',
                   'sub x0, x0, #0x118', 'str w9, [sp, #8]', '<battery_chg_write>')
    check_sequence(function_body(code, 'moisture_detection_en_store'),
                   'mov x8, #0x800000000 ', 'stur x8, [sp, #28]', 'ldr w8, [x20, #392]',
                   'sub x0, x20, #0x118', 'str w8, [sp, #24]', '<battery_chg_write>')
    check_sequence(function_body(code, 'qti_battery_charger_get_prop'),
                   'cbz w1, 1b65d4 ', 'ldr w10, [x19, #620]', 'mov x8, #0x1500000000 ',
                   'stur x8, [sp, #12]', 'str w10, [sp, #8]', '<battery_chg_write>')
    # The class pointer is embedded at +280. The callback uses relative
    # offsets 436 and 424 to reach the same DC opcode and cache.
    check_sequence(probe, 'add x0, x19, #0x118', 'ADD_ABS_LO12_NC .data+0x16780 ',
                   'str x8, [x19, #296]', 'CALL26 __class_register')
    check_sequence(function_body(code, 'wireless_boost_en_show'), 'mov x9, #0x600000000 ',
                   'mov x20, x0', 'mov w2, #0x18 ', 'mov x8, #0x800a ', 'stur x9, [sp, #12]',
                   'ldr w9, [x0, #436]', 'sub x0, x0, #0x118', 'str w9, [sp, #8]',
                   '<battery_chg_write>', 'tbnz w0, #31,', 'ldr x8, [x20, #424]',
                   'ldr w3, [x8, #24]', 'CALL26 scnprintf')
    check_sequence(probe, 'mov w8, #0x300 ', 'str w8, [x0, #272]',
                   'mov w8, #0x35 ', 'str w8, [x19, #720]')
    check_sequence(function_body(code, 'oplus_chg_set_wls_icl'),
                   'mov w8, #0x16b7 ', 'ldrb w9, [x0, x8]', 'mov w8, #0x3e8 ',
                   'mul w8, w1, w8', 'cmp w9, #0x1', 'b.ne 1d2050 ',
                   'ldr w10, [x0, #272]', 'mov x9, #0x7300000000 ', 'stur x9, [sp, #12]',
                   'str w10, [sp, #8]', 'b 1d2070 ', '1d2050:', 'str w8, [sp, #20]',
                   'mov x9, #0x800000000 ', 'stur x9, [sp, #12]', 'ldr w8, [x0, #720]',
                   'str w8, [sp, #8]', 'mov w2, #0x18 ', '<battery_chg_write>')
    require(struct.unpack_from('<16I', data, 0xf85c) ==
            (4, 12, 8, 17, 16, 0, 0, 0, 38, 0, 52, 0, 0, 0, 0, 0), 'DC property map')
    check_sequence(probe, '.rodata+0xf85c ', 'str x8, [x19, #696]', 'mov x8, #0x10 ',
                   'movk x8, #0x34, lsl #32', 'str x8, [x19, #712]', 'ldr w8, [x19, #712]',
                   'lsl x1, x8, #2', 'CALL26 devm_kmalloc', 'str x0, [x19, #704]')
    require(jump(data, 0xee38, 2, 52-4, 0x1bcf1c) == 0x1bd2dc, 'DC response case')
    check_sequence(rx, '1bd2dc:', 'cmp x2, #0x18', 'b.ne 1bd648 ', 'ldr w5, [x1, #20]',
                   'cbz w5, 1bd920 ', 'b.lt 1bd570 ', 'b 1bd568 ', '1bd570:', 'mov w8, #0x1 ',
                   'strb w8, [x20, #649]', '1bd578:', 'ldrb w8, [x20, #649]', 'cmp w8, #0x1',
                   'b.ne 1bd58c ', '1bd584:', 'add x0, x0, #0x1e8', 'CALL26 complete',
                   '1bd648:', 'b.lt 1bd578 ', '1bd920:', 'ldr w8, [x1, #12]',
                   'ldr w9, [x0, #712]', 'cmp w8, w9', 'b.cs 1bd578 ', 'ldr x9, [x0, #704]',
                   'b 1bd9a8 ', '1bd9a8:', 'ldr w10, [x1, #16]', 'str w10, [x9, x8, lsl #2]',
                   'b 1bd584 ')
    check_rx106_binding(data, code)
    # Exit (0) returns the preloaded debug wrapper. Init (1) branches to
    # another wrapper. Both query the selected IC before invoking the result.
    for table, width, base, exit_pc, init_pc in (
            (0x8e20, 2, 0xe42b8, 0xe5308, 0xe42b8),
            (0xc658, 1, 0x12e43c, 0x12e474, 0x12e43c),
            (0x19e58, 1, 0x232400, 0x232438, 0x232400)):
        require(tuple(jump(data, table, width, i, base) for i in (0, 1)) == (exit_pc, init_pc),
                'review RX lifecycle dispatch')
    check_sequence(function_body(code, 'oplus_chg_ic_debug_get_func'),
                   'e42ac:', 'ADR_PREL_PG_HI21 .text+0xeae64', 'br x11',
                   'e42b8:', 'ADR_PREL_PG_HI21 .text+0xeaef0', 'e5308:', 'ret')
    for op, arg, lookup, invoke in (('exit', 'mov w1, wzr', 'eaea0:', 'eaec8:'),
                                    ('init', 'mov w1, #0x1 ', 'eaf2c:', 'eaf54:')):
        check_sequence(function_body(code, 'ic_auto_debug_oplus_ic_func_' + op),
                       'ldr x8, [x0, #280]', arg, lookup, 'blr x8', 'cbz x0, ',
                       'mov x0, x19', invoke, 'blr x8', 'mov w0, #0xfffffdf4')
    for table, base, body, cases in (
            (0xc658, 0x12e43c, function_body(code, 'oplus_chg_vr_get_func'),
             ((0x12e658, 0x13088c), (0x12e634, 0x130a00))),
            (0x19e58, 0x232400, body_at(code, 0x2323cc, 'oplus_chg_get_func'),
             ((0x2325a8, 0x233a84), (0x232584, 0x233e04)))):
        for method, (case, target) in enumerate(cases, 112):
            require(jump(data, table, 1, method, base) == case, 'RX mode selector')
            selector_entry(body, case, target)
    check_sequence(function_body(code, 'oplus_chg_vr_get_rx_mode'),
                   '130904:', 'mov w2, #0x70 ', '<oplus_chg_ic_func_check_support_by_table>',
                   '130938:', 'ldr x8, [x22, #24]', 'mov w1, #0x70 ', '<oplus_chg_ic_debug_get_func>',
                   'ldr x9, [x22, #24]', 'ldr x0, [x9, x23]', '130978:', 'blr x8')
    check_sequence(function_body(code, 'p9415_driver_probe'),
                   '231718:', '.rodata.str1.1+0xcaf50', 'CALL26 of_find_property', 'cset w8, ne',
                   '23174c:', 'strb w8, [x19, #76]')
    check_sequence(function_body(code, 'p9415_get_rx_mode'),
                   '233abc:', 'ldr w8, [x19, #68]', 'cmp w8, #0x31 ', 'b.eq 233b24 ',
                   'cmp w8, #0x4 ', 'b.eq 233b58 ', 'cbnz w8, 233c40 ', 'mov w1, #0x88 ',
                   '<p9415_read_data>', '233b24:', 'ldr w8, [x19, #72]', 'cbz w8, 233bb4 ',
                   'mov w1, #0x84 ', '<p9415_read_data>', 'ldrb w9, [x19, #76]', 'tbnz w9, #0, 233d10 ',
                   '233c44:', 'str w3, [x1]', '233d18:', 'cmp w8, #0x15 ', 'b.ls 233d30 ',
                   'mov w8, #0x16 ', 'str w8, [x19, #72]', 'cmp w8, #0x14 ', 'b.cc 233d44 ',
                   'mov w8, #0x14 ', 'str w8, [x19, #72]', 'mov w8, #0xa ', 'str w8, [x19, #72]')
    # Both selectors use byte offsets in instruction units. The physical
    # selector name is shared by several independent chip implementations.
    require(jump(data, 0x8e20, 2, 124, 0xe42b8) == 0xe52cc and
            jump(data, 0xc658, 1, 124, 0x12e43c) == 0x12e52c and
            jump(data, 0x19e58, 1, 124, 0x232400) == 0x2324a0, 'RX callback dispatch')
    check_sequence(function_body(code, 'oplus_chg_ic_debug_get_func'),
                   'e52d0:', 'ldr x8, [x8, #280]', 'e52fc:', 'blr x8')
    require(jump(data, 0xc658, 1, 106, 0x12e43c) == 0x12e64c
            and jump(data, 0x19e58, 1, 106, 0x232400) == 0x23259c,
            'virtual and P9415 RX current selectors')
    for pc, base, case, target in (('12e454', 'c658', '12e64c', '12ffd4'),
                                   ('232418', '19e58', '23259c', '2334a4')):
        begin = code.find(pc + ': R_AARCH64_ADR_PREL_PG_HI21')
        require(begin >= 0, 'missing RX selector')
        check_sequence(' '.join(code[begin:begin+16000].split()), '.rodata+0x' + base,
                       'ldrb w11, [x9, x8]', 'add x10, x10, x11, lsl #2', 'br x10',
                       case + ': R_AARCH64_ADR_PREL_PG_HI21 .text+0x' + target,
                       'ADD_ABS_LO12_NC .text+0x' + target)
    check_sequence(function_body(code, 'oplus_chg_vr_get_iout'), 'mov w2, #0x6a ',
                   '<oplus_chg_ic_func_check_support_by_table>', 'mov w1, #0x6a ',
                   '<oplus_chg_ic_debug_get_func>', 'blr x8', 'mov w20, w0', 'mov w0, w20')
    check_sequence(function_body(code, 'p9415_get_iout'), 'mov x19, x1', 'add x2, sp, #0x4',
                   'mov w1, #0x44 ', 'mov w3, #0x2 ', '<p9415_read_data>',
                   'tbnz w0, #31, 233514 ', 'ldrh w8, [sp, #4]', 'str w8, [x19]')
    check_sequence(function_body(code, 'p9415_read_data'), 'mov w21, w3', 'strh wzr, [sp, #4]',
                   'strb w1, [sp, #5]', 'CALL26 mutex_lock', 'mov w2, #0x2 ', 'mov w3, wzr',
                   'CALL26 i2c_transfer_buffer_flags', 'cmp w0, #0x1', 'b.gt 235e50 ',
                   '235e50:', 'mov w2, w21', 'mov w3, #0x1 ', 'CALL26 i2c_transfer_buffer_flags',
                   'cmp w0, w21', 'b.ge 235e9c ', 'mov w8, #0xfffffffb', 'csel w20, w0, w8, lt',
                   'CALL26 mutex_unlock', '<p9415_i2c_err_inc>', '235e9c:', 'CALL26 mutex_unlock')
    # work is embedded at +0x3a8. Its +5572 is the parent's +6508.
    # A failing RX getter may leave the zero-initialized local unchanged.
    check_sequence(function_body(code, 'oplus_chg_wls_data_update_work'),
                   'mov x19, x0', 'str wzr, [sp, #24]', 'sub x20, x19, #0x3a8',
                   'mov x0, x20', '<oplus_chg_wls_update_track_info>',
                   'add x1, sp, #0x18', '<oplus_chg_wls_rx_get_iout>',
                   'tbz w0, #31, 84194 ', 'b.ge 84374 ', '84194:',
                   'ldp w8, w9, [sp, #20]', 'str w9, [x19, #5572]',
                   '84374:', 'b 84194 ', 'b 841b4 ', 'b 841d4 ')
    check_sequence(function_body(code, 'oplus_chg_wls_rx_get_iout'),
                   'mov x19, x1', 'mov w1, #0x6a ', '<oplus_chg_ic_debug_get_func>',
                   'mov x1, x19', 'blr x8', 'tbnz w0, #31, 133674 ')
    for state in ('epp', 'epp_plus', 'quiet'):
        check_sequence(function_body(code, 'oplus_chg_wls_rx_handle_state_' + state),
                       '<oplus_chg_wls_nor_get_input_curr>', 'tbnz w0, #31,',
                       'ldr w8, [sp, #4]', 'ldr w8, [x19, #6508]', 'str w8, [sp, #4]')
    check_sequence(function_body(code, 'oplus_chg_vb_get_wls_input_curr'),
                   *('add w8, w9, w8', 'str w8, [x19]') * 2)
    for suffix, index in [('curr', 3), ('vol', 1)]:
        selector = 'mov w1, #0xed ' if index == 3 else 'mov w1, #0xee '
        check_sequence(function_body(code, 'oplus_chg_wls_nor_get_input_' + suffix),
                       selector, '<oplus_chg_ic_debug_get_func>', 'blr x8')
        check_sequence(function_body(code, 'oplus_chg_vb_get_wls_input_' + suffix),
                       *(selector, 'blr x8') * 3)
        getter = function_body(code, 'oplus_chg_get_wls_input_' + suffix)
        check_sequence(getter, f'mov x9, #{index << 32:#x} ', 'stur x9, [sp, #12]',
                       'mov x8, #0x800a ', 'mov w2, #0x18 ', 'ldr w8, [x20, #716]',
                       'str w8, [sp, #8]', '<battery_chg_write>', 'tbnz w0, #31,',
                       'ldr x8, [x20, #704]', 'mov w9, #0x4dd3 ', 'movk w9, #0x1062, lsl #16',
                       f'ldr w8, [x8, #{4*index}]', 'umull x8, w8, w9', 'lsr x8, x8, #38',
                       'str w8, [x19]')


def glink_trace(data, code, driver):
    probe = function_body(code, 'battery_chg_probe')
    check_sequence(probe, 'ADD_ABS_LO12_NC .rodata+0xf9b4 ', 'str x8, [x19, #648]',
                   'mov x8, #0x4c ', 'movk x8, #0x32, lsl #32', 'str x8, [x19, #664]',
                   'mov w8, #0x33 ', 'str w8, [x19, #672]', '.text+0x1bceb0 ',
                   'CALL26 pmic_glink_register_client', '<oplus_sm8350_ic_register>')
    properties = struct.unpack_from('<76I', data, 0xf9b4)
    require(properties.count(38) == 1 and properties.index(38) == 5, 'USB property map changed')
    for op, reg, opcode_field in [('set', 'x21', 672), ('get', 'x20', 668)]:
        body = function_body(code, 'oplus_chg_8350_' + op + '_icl')
        check_sequence(body, 'ldr x9, [%s, #648]' % reg, 'cmp w10, #0x26 ',
                       'ldr w8, [%s, #%d]' % (reg, opcode_field), 'mov w2, #0x18 ',
                       '<battery_chg_write>')
    check_sequence(function_body(code, 'oplus_chg_8350_get_icl'), 'ldrb w8, [x20, x23]',
                   'ldr w10, [x20, #268]', '<battery_chg_write>', 'tbnz w0, #31',
                   'ldr x8, [x20, #256]', 'ldr x8, [x20, #656]', 'ldr w8, [x8]')
    tx = function_body(code, 'battery_chg_write')
    check_sequence(tx, 'cbz w8, 1b7714 ', 'mov w0, wzr ', 'CALL26 mutex_lock ',
                   'str wzr, [x19, #488]', 'CALL26 pmic_glink_write ', 'cbz w0, 1b771c ',
                   '1b7714: 2a1f03e0 mov w0, wzr ', '1b7718: d65f03c0 ret ',
                   'add x0, x19, #0x1e8 ', 'CALL26 wait_for_completion_timeout ',
                   'cbz w0, 1b7744 ', 'mov w0, #0xffffffc3 ', 'mov w0, #0xffffff92 ')
    rx = function_body(code, 'battery_chg_callback')
    check_dc_consumers(data, code, probe, rx)
    check_sequence(rx, 'ldr w9, [x1, #8]', 'sub w8, w9, #0x4 ', '.rodata+0xee38 ',
                   'adr x11, 1bcf1c ', 'ldrh w12, [x10, x8, lsl #1]', 'add x11, x11, x12, lsl #2')
    require(jump(data, 0xee38, 2, 0x30-4, 0x1bcf1c) == 0x1bd19c, 'battery get dispatch')
    check_sequence(probe, 'mov x8, #0x46 ', 'movk x8, #0x30, lsl #32', 'str x8, [x19, #616]',
                   'mov w8, #0x31 ', 'str w8, [x19, #624]', 'str x0, [x19, #608]')
    check_sequence(tx, 'ldr w8, [x0, #776]', 'cbz w8, 1b7714 ', 'mov w0, wzr',
                   '1b7714:', 'mov w0, wzr', 'ret', 'mov w1, #0x271 ', 'CALL26 wait_for_completion_timeout')
    check_sequence(rx, '1bd19c:', 'cmp x2, #0x90', 'b.ne 1bd524 ', 'ldr x8, [x0, #592]',
                   'cbz x8, 1bd524 ', 'CALL26 strcmp', 'b 1bd584 ', '1bd524:', 'cmp x2, #0x18',
                   'b.ne 1bd808 ', 'ldr w5, [x1, #20]', 'cbz w5, 1bd994 ', '1bd584:',
                   'add x0, x0, #0x1e8', 'CALL26 complete', '1bd994:', 'ldr w8, [x1, #12]',
                   'ldr w9, [x0, #616]', 'cmp w8, w9', 'b.cs 1bd578 ', 'ldr x9, [x0, #608]',
                   'ldr w10, [x1, #16]', 'str w10, [x9, x8, lsl #2]', 'b 1bd584 ')
    for opcode, dest in [(0x31, 0x1bd584), (0x32, 0x1bd908), (0x33, 0x1bd584)]:
        case = jump(data, 0xee38, 2, opcode-4, 0x1bcf1c)
        require(re.search(r'\b%x: [0-9a-f]+ cmp x2, #0x18 \w+: \w+ b\.ne \w+ <[^>]+> (?:// b\.any )?'
                          r'\w+: \w+ ldr w5, \[x1, #20\] \w+: \w+ cbz w5, %x ' %
                          (case, dest), rx), 'GLINK response case changed')
    check_sequence(rx, 'add x0, x0, #0x1e8 ', 'CALL26 complete ', '1bd908: ',
                   'ldr w8, [x1, #12]', 'ldr w9, [x0, #664]', 'cmp w8, w9 ',
                   'b.cs 1bd578 ', 'ldr x9, [x0, #656]', 'b 1bd9a8 ', '1bd9a8: ',
                   'ldr w10, [x1, #16]', 'str w10, [x9, x8, lsl #2]', 'b 1bd584 ')
    return dict(alternate=alternate_trace(driver, code), transport=transport_trace(driver, code),
                battery_get_opcode=48, battery_set_opcode=49, battery_entries=70,
                battery_reply_sizes=[24, 144], output_freshness_verified=False,
                usb_property=38, usb_index=5, usb_get_opcode=50, usb_set_opcode=51,
                response_bytes=24, shared_completion_offset=488, zero_without_send_possible=True,
                alternate_get_path=True, fresh_response_verified=False, effective_limit_verified=False)


def limit_trace(folder, direct, indirect):
    dispatch = ['oplus_wired_set_icl', 'oplus_wired_get_icl', 'oplus_chg_vb_set_icl', 'oplus_chg_vb_get_icl']
    for fn in dispatch:
        require(fn in indirect and 'oplus_chg_ic_debug_get_func' in direct[fn], 'ICL dispatch ' + fn)
    require({'find_votable', 'vote'} <= direct['oplus_chg_set_icl_by_vote'], 'ICL vote changed')
    glink = {
        'oplus_chg_8350_set_icl': ['battery_chg_write', 'oplus_chg_8350_get_icl', 'queue_delayed_work_on'],
        'oplus_chg_8350_get_icl': ['battery_chg_write'],
        'battery_chg_write': ['pmic_glink_write', 'wait_for_completion_timeout'],
    }
    for fn, targets in glink.items():
        require(set(targets) <= direct[fn], 'GLINK ICL path changed ' + fn)
    generic = folder / 'phy_generic.ko'
    require('of:N*T*Cusb-nop-xceiv' in command('modinfo', '-F', 'alias', str(generic)).splitlines(),
            'generic PHY alias changed')
    gpio = function_body(command('objdump', '-dr', str(generic)), 'nop_gpio_vbus_thread')
    check_sequence(gpio, 'mov w2, #0x86a0 ', 'mov w1, wzr ', 'movk w2, #0x1, lsl #16',
                   'CALL26 regulator_set_current_limit')
    return dict(glink_references=glink, vendor_indirect_dispatch=dispatch, generic_phy_compatible='usb-nop-xceiv',
                generic_regulator_arguments=[0, 100000], independent_limit_verified=False)


def supply_trace(driver, disassembly, table, symbol):
    # Offsets and register allocation only describe the pinned crDroid build.
    phy = driver.with_name('phy_msm_snps_eusb2.ko')
    code = command('objdump', '-dr', str(phy))
    require(re.search(r'\[\s*329\]\s+qcom,port-num\s*$', command('readelf', '-p', '.rodata.str1.1',
                                                               str(phy)), re.M), 'port property')
    # Port field at 608 = embedded work at 504 + worker displacement 104.
    check_sequence(function_body(code, 'msm_eusb2_phy_probe'),
                   '.rodata.str1.1+0x329 ', 'CALL26 of_find_property', 'cbz x0, 168 ',
                   'add x2, x19, #0x260 ', 'CALL26 device_property_read_u8_array',
                   'add x9, x9, #0x0 ', 'ADD_ABS_LO12_NC .text+0x19d0 ', 'str x9, [x19, #528]')
    check_sequence(function_body(code, 'msm_eusb2_phy_set_power'),
                   'add x2, x0, #0x1f8 ', 'CALL26 queue_work_on')
    work = function_body(code, 'msm_eusb2_phy_vbus_draw_work')
    check_sequence(work, 'sub x20, x0, #0x1f8 ', 'ldrb w3, [x0, #104]')
    check_sequence(work, 'sub w8, w3, #0x2', 'cmp w8, #0x2', 'b.hi 1a34 ',
                   '.rodata.str1.1+0x110 ', 'CALL26 snprintf', 'mov w8, #0x7375',
                   'movk w8, #0x62, lsl #16', 'str w8, [sp, #16]', 'add x0, sp, #0x10 ',
                   'CALL26 power_supply_get_by_name', 'cbnz x0, 1a6c ', 'CALL26 _dev_err',
                   'b 1aa0 ', 'mov w9, #0x3e8 ', 'mov w1, #0x26 ', 'mul w8, w8, w9',
                   'str w8, [sp, #8]', 'CALL26 power_supply_set_property', '1aa0:')
    require(re.search(r'\[\s*110\]\s+usb-%u\s*$', command('readelf', '-p', '.rodata.str1.1',
                                                       str(phy)), re.M), 'unexpected supply format')
    desc, size = symbol('usb_psy_desc', '.data')
    setter, _ = symbol('usb_psy_set_prop', '.text')
    require(size >= 64 and table.get(('.data', desc + 56)) == ('.text', setter), 'wrong setter')
    strings = command('readelf', '-p', '.rodata.str1.1', str(driver))
    for offset, name in [(0xf687, 'usb'), (0x7da7, 'WIRED_CHARGE_SUSPEND'), (0x2857b, 'USB_PSY_VOTER')]:
        require(re.search(r'\[\s*%x\]\s+%s\s*$' % (offset, name), strings, re.M), 'supply string ' + name)
    require(table.get(('.data', desc)) == ('.rodata.str1.1', 0xf687), 'wrong supply name')
    registration = function_body(disassembly, 'oplus_gki_subscribe_wired_topic')
    check_sequence(registration, 'add x1, x1, #0x0 ', 'ADD_ABS_LO12_NC .data+0x%x ' % desc,
                   'CALL26 devm_power_supply_register')
    check_sequence(function_body(disassembly, 'usb_psy_set_prop'), 'mov w21, w1', 'cmp w21, #0x26 ',
                   'b.ne 2f90 ', 'CALL26 oplus_chg_get_common_charge_icl_support_flags',
                   'tbz w0, #0, 2fec ', '.rodata.str1.1+0x7da7 ', 'CALL26 find_votable',
                   '.rodata.str1.1+0x2857b ', 'CALL26 vote', 'CALL26 queue_delayed_work_on')
    switch_code = command('objdump', '-dr', str(driver.with_name(SWITCH + '.ko')))
    switch, _, _ = extract_edges(switch_code)
    references = {
        'typec_switch_to_fast_charger': ['wcd_usbss_switch_update'],
        'wcd_usbss_switch_update': ['wcd_usbss_dpdm_switch_update', 'regmap_write',
                                    'queue_delayed_work_on', 'cancel_delayed_work_sync'],
        'wcd_usbss_dpdm_switch_update': ['regmap_update_bits_base'],
    }
    for caller, targets in references.items():
        require(set(targets) <= switch[caller], 'switch dispatch changed ' + caller)
    return dict(switch_checks=switch_trace(switch_code, driver.with_name(SWITCH + '.ko')),
                port_property='qcom,port-num', queued_by='msm_eusb2_phy_set_power',
                lookup_names=['usb', 'usb-2', 'usb-3', 'usb-4'], property_id=38, value_multiplier=1000,
                missing_lookup_skips_setter=True, candidate_module=CHARGER, descriptor='usb_psy_desc',
                candidate_name='usb', setter='usb_psy_set_prop', conditional_vote='WIRED_CHARGE_SUSPEND',
                switch_references=references, numbered_providers_verified=False,
                runtime_provider_verified=False, independent_switch_verified=False, load_permitted=False)


def check_bulk_targets(region):
    """Check destination setup in this build. Caller buffers can still alias other objects."""
    body = ' '.join(region.split())
    for site, offset, reg in ((0x1bd8a8, 0x27dc, 9), (0x1bd8f8, 0x200c, 8),
                              (0x1bd968, 0x1dfc, 8), (0x1bdd14, 0x26f8, 9),
                              (0x1bde14, 0x1b9c, 8)):
        check_sequence(body, f'{site-20:x}:', f'mov w{reg}, #{offset:#x} ',
                       f'add x0, x0, x{reg} ', f'{site:x}:', 'CALL26 memcpy')
    check_sequence(body, '1bde6c:', 'ldr x8, [x0, #8800]', 'add x0, x8, #0x10 ', 'CALL26 memcpy')
    # Two additional clears via aliases are checked separately in the caller.
    for site in (0x1c623c, 0x1c62c8, 0x1c63c4, 0x1c645c, 0x1c86ec, 0x1c8824,
                 0x1c88b0, 0x1c899c, 0x1c8a28, 0x1c8af4, 0x1c8b6c, 0x1d2f38):
        start = site - (32 if site == 0x1c645c else 12)
        base = 20 if site == 0x1d2f38 else 19
        check_sequence(body, f'{start:x}:', f'ldr x0, [x{base}, #8800]', 'mov w2, #0x214 ',
                       f'{site:x}:', 'CALL26 memset')
    check_sequence(body, '1c52a0:', 'mov x19, x1 ', 'add x0, x19, w25, sxtw', 'CALL26 memcpy',
                   'add x8, x19, w25, sxtw', 'mov x0, x8 ', 'CALL26 memcpy', 'mov x0, x19 ', 'CALL26 memcpy')
    for source, site in ((0x1c6210, 0x1c62b8), (0x1c65ec, 0x1c6634), (0x1c87f8, 0x1c88a0),
                         (0x1c8970, 0x1c8a18), (0x1c8ac4, 0x1c8b5c)):
        reg = 20 if site == 0x1c8b5c else 21
        check_sequence(body, f'{source:x}:', f'mov x{reg}, x1 ', f'{site-8:x}:',
                       f'mov x0, x{reg} ', f'{site:x}:', 'CALL26 memcpy')
    check_sequence(body, '1c94c8 <', 'add x24, sp, #0x4 ', 'add x0, x24, #0x10 ', 'CALL26 memset',
                   'add x0, x24, #0x10 ', 'CALL26 memcpy', '1ca58c:', 'add x21, sp, #0x8 ',
                   'add x0, x21, #0xc ', 'CALL26 memcpy', '1cb430:', 'sub x9, x29, #0x18 ',
                   'add x0, x9, x8 ', 'CALL26 memset', '1d2ff0:', 'add x0, sp, #0x8 ', 'CALL26 memcpy',
                   *('add x10, sp, #0xc ', 'add x0, x10, #0x1c ', 'CALL26 memcpy') * 2)


def check_soccp_and_ic_lifetime(code):
    """Bounded first textual use, without inferring register liveness across branches."""
    region = code[code.index('00000000001b59ac <'):code.index('00000000001d7130 <')]
    instructions = re.findall(r'^\s*[0-9a-f]+:\s+[0-9a-f]{8}\s+([^\n]+)', region, re.M)
    reads = 0
    for i, insn in enumerate(instructions):
        mov = re.match(r'mov\s+w(\d+), #0x16b7\b', insn)
        if not mov:
            continue
        reg = mov[1]
        use = next((line for line in instructions[i+1:i+51]
                    if re.search(r'\b[wx]' + reg + r'\b', line)), '')
        require(re.match(r'ldrb\s+w\d+, \[x\d+, x' + reg + r'\]', use), 'SOCCP immediate use')
        reads += 1
    require(reads == 89, 'SOCCP read sites')
    bulk = re.findall(r'R_AARCH64_CALL26\s+(memcpy|memset|memmove)\b', region)
    require(bulk.count('memcpy') == 19 and bulk.count('memset') == 17 and len(bulk) == 36,
            'charger bulk operation sites')
    check_bulk_targets(region)
    retry = function_body(code, 'oplus_chg_wls_mms_init_work')
    require(code.count('.data+0x4900\n') == 14 and retry.count('.data+0x4900 ') == 14,
            'wireless shared retry references')
    check_sequence(retry, '86c84:', 'ldr w8, [x20]', 'subs w8, w8, #0x1 ', 'b.lt 86d24 ',
                   '86c94:', 'str w8, [x20]')
    gauge = function_body(code, 'oplus_chg_8350_gauge_get_func')
    for offset in (0x1c61d4, 0x1c9010, 0x1c65b4, 0x1c526c, 0x1c87bc, 0x1c8934):
        check_sequence(gauge, f'ADD_ABS_LO12_NC .text+{offset:#x} ', 'b 1c3538 ')
    check_sequence(function_body(code, 'oplus_get_three_level_term_volt0'),
                   'mov x19, x1 ', 'mov x1, sp ', 'mov w2, #0x12 ',
                   'bl 1c8a84 <oplus_get_three_level_term_volt>', 'cbnz w0, 1c9068 ',
                   'ldrh w8, [sp]', 'str w8, [x19]')
    check_sequence(function_body(code, 'oplus_chg_wls_driver_probe'),
                   '7b3dc:', 'system_wq', 'add x2, x19, #0xed0 ', 'mov x3, xzr ', 'CALL26 queue_delayed_work_on',
                   'cbz w8, 7b440 ', 'mov w21, #0x14a8 ', 'CALL26 __msecs_to_jiffies',
                   'add x2, x19, x21', '7b43c:', 'CALL26 queue_delayed_work_on')
    check_sequence(function_body(code, 'oplus_chg_wls_mms_init_work'),
                   '86c84:', 'LDST32_ABS_LO12_NC .data+0x4900 ', 'subs w8, w8, #0x1 ',
                   'b.lt 86d24 ', 'str w8, [x20]', 'LDST32_ABS_LO12_NC .data+0x4900 ',
                   'CALL26 queue_delayed_work_on', '86cc0:', 'str wzr, [x9]',
                   'LDST32_ABS_LO12_NC .data+0x4900 ', '86d34:', 'str wzr, [x20]',
                   'LDST32_ABS_LO12_NC .data+0x4900 ')
    check_sequence(function_body(code, 'oplus_chg_wls_driver_probe'),
                   'ADD_ABS_LO12_NC .text+0x868f8 ', 'str x8, [x19, #3816]')
    check_sequence(function_body(code, 'oplus_chg_wls_mms_init_work'),
                   'sub x20, x0, #0xed0 ', 'mov x19, x0 ', '86c90:', 'system_wq',
                   'mov x2, x19 ', 'mov w3, #0x19 ', 'CALL26 queue_delayed_work_on',
                   'sub x2, x19, #0xaa0 ', 'system_wq', 'CALL26 queue_delayed_work_on',
                   'system_wq', 'sub x2, x19, #0xbb0 ', 'CALL26 queue_delayed_work_on')
    # VOOC policy counters use cached words. A threshold crossing is
    # neither independent current feedback nor confirmation of a write.
    check_sequence(function_body(code, 'oplus_voocphy_interrupt_handler'),
                   '1f13ac:', 'ldr x8, [x19, #16]', 'ldr x8, [x8, #48]', '1f13d0:', 'blr x8',
                   'ldrb w8, [x19, #152]', 'b.ne 1f1410 ', 'ldr x8, [x19, #40]',
                   '1f13e8:', 'ldr x8, [x8, #48]', '1f140c:', 'blr x8',
                   'ldr w8, [x19, #388]', 'str w8, [x19, #392]',
                   '1f16cc:', 'ldr x8, [x8, #120]', '1f16ec:', 'blr x8',
                   'str w0, [x19, #412]', 'add w2, w8, w0 ', 'str w2, [x19, #388]',
                   '1f1768:', 'ldr w9, [x19, #388]', 'cmp w9, #0x259 ',
                   '1f1794:', 'blr x8', '1f1be4:', 'ldr w8, [x19, #388]',
                   'ldr w9, [x19, #3132]', '1f1bf4:', 'CALL26 oplus_dual_chan_buck_reset')
    check_sequence(function_body(code, 'voocphy_service'),
                   '1fea10:', 'ldr w9, [x19, #2000]', '1fea20:', 'str w9, [x19, #2244]')
    # Wired init work is at device +280. The plugin work is at +1416.
    # Both reach the topic at +24, distinct from state_keep's own +240.
    check_sequence(function_body(code, 'oplus_mms_wired_update_online'),
                   '16cb74:', '<oplus_mms_get_drvdata>', 'mov w0, wzr',
                   'ldrb w8, [x8, #2817]', 'str w8, [x19]')
    check_sequence(body_at(code, 0x16e308, 'oplus_wired_vooc_subs_callback'),
                   '16e350:', 'cmp w2, #0x4 ', 'ldr x0, [x19, #40]',
                   '<oplus_mms_get_item_data>', 'add x2, x19, #0x588 ',
                   'strb w9, [x19, #2821]', 'b 16e418 ', '16e41c:', 'CALL26 queue_work_on',
                   '16e420:', 'b 16e448 ')
    check_sequence(function_body(code, 'oplus_mms_wired_init_work'),
                   '1666d8:', 'sub x19, x0, #0x118 ', 'mov x20, x0 ',
                   '166c60:', '.rodata+0xda60 ', '<devm_oplus_mms_register>',
                   'stur x0, [x20, #-256]')
    check_sequence(function_body(code, 'oplus_mms_wired_plugin_handler_work'),
                   '1685ac:', 'sub x26, x0, #0x570 ', 'str xzr, [sp, #8]',
                   'sub x8, x0, #0x560 ', 'mov w1, #0x4 ', 'mov w3, wzr',
                   '<oplus_mms_get_item_data>', '1685ec:', 'ldr w8, [sp, #8]',
                   'cset w8, ne', '168628:', 'strb w8, [x19, #1405]',
                   'mov w1, #0xc8 ', '<oplus_chg_ic_debug_get_func>', '168678:', 'blr x8',
                   'tbnz w0, #31, 168b4c ', 'tbz w8, #0, 1686cc ', 'mov w20, #0x1 ',
                   '168740:', 'mov w20, wzr', '1687c4:', 'tbnz w20, #0, 1687e0 ',
                   'ldrb w8, [x19, #1405]', '1687e8:', 'and w21, w8, #0x1',
                   '168834:', 'ldrb w8, [x19, #1401]', 'cmp w8, w21', 'b.ne 1688d4 ',
                   '1688d0:', 'b 168a3c ', '1688e4:', 'strb w21, [x19, #1401]',
                   '168920:', 'strb w21, [x19, #1401]', 'strb w21, [x19, #1408]',
                   '168994:', 'ldrb w8, [x19, #1573]',
                   'mov w9, #0x13 ', 'mov w8, #0x3 ', 'csel w2, w9, w8, ne',
                   '<oplus_mms_alloc_msg>', 'ldr x0, [x26]', '1689c4:',
                   '<oplus_mms_publish_msg_sync>', '1689f0:', 'mov w0, #0x1 ',
                   'mov w1, #0x1 ', 'mov w2, #0x1 ', '<oplus_mms_alloc_msg>',
                   'ldr x0, [x26]', '168a10:', '<oplus_mms_publish_msg>',
                   'tbz w0, #31, 168a3c ', '168a28:', 'CALL26 kfree')
    check_sequence(function_body(code, 'state_keep_init'),
                   '1abe38:', '.rodata+0xe630 ', '<devm_oplus_mms_register>',
                   'str x0, [x19, #240]')
    check_sequence(function_body(code, 'state_keep_set_wired_keep'),
                   '1af088:', 'mov w2, #0x1 ', '<oplus_mms_alloc_msg>',
                   'ldr x0, [x19, #240]', '1af0a0:', '<oplus_mms_publish_msg_sync>')
    # Both notification lists reach the same callback field at +192.
    check_sequence(function_body(code, 'oplus_chg_wls_subscribe_wired_topic'),
                   '88acc:', 'ADD_ABS_LO12_NC .text+0x913b8 ', '88af0:',
                   '<oplus_mms_subscribe>', 'str x0, [x19, #176]')
    check_sequence(function_body(code, 'oplus_mms_subscribe'),
                   '147c3c:', 'mov x23, x2 ', '147da8:', 'str x23, [x20, #192]',
                   'stp x19, x22, [x20, #128]')
    check_sequence(function_body(code, 'oplus_mms_notify_caller'),
                   '148ef0:', 'ldr x8, [x20, #16]', '148f24:', 'blr x8',
                   '148f90:', 'ldr x8, [x20, #32]', '148fc4:', 'blr x8')
    check_sequence(function_body(code, 'oplus_chg_wls_wired_subs_callback'),
                   '913d8:', 'cmp w1, #0x1 ', '913e8:', 'b.ne 916a4 ',
                   '91408:', 'cmp w2, #0x1 ', '91420:', '<oplus_mms_get_item_data>',
                   'ldr w9, [sp]', '91434:', 'cbz w9, 91604 ', '91738:', 'b 91610 ')
    check_sequence(function_body(code, 'oplus_mms_msg_work'),
                   '149128:', 'mov x2, x19 ', '14912c:', '.bss+0xbbf0 ',
                   '149134:', 'CALL26 queue_delayed_work_on', 'b 149168 ')
    # upgrade_fw_work receives device +800. Its deferred byte at work
    # +5905+21 is consumed at device +6718+8 on the wired callback path.
    check_sequence(function_body(code, 'oplus_chg_wls_upgrade_fw_work'),
                   '837b8:', 'mov w9, #0x1711 ', 'sub x20, x19, #0x320 ',
                   'add x21, x19, x9 ', '837f8:', 'tbz w8, #0, 83a08 ',
                   '83c5c:', 'mov w8, #0x1 ', 'strb w8, [x21, #21]')
    check_sequence(function_body(code, 'oplus_chg_wls_wired_subs_callback'),
                   '913e0:', 'ldr x19, [x0, #136]', 'mov w9, #0x1a3e ',
                   'add x21, x19, x9 ', '9147c:', 'CALL26 queue_delayed_work_on',
                   '9161c:', 'b.ne 9162c ', 'mov w8, #0x4b8 ', 'b 91630 ',
                   '9162c:', 'mov w8, #0x430 ', '91630:', 'system_wq',
                   'add x2, x19, x8 ', '91644:', 'CALL26 queue_delayed_work_on',
                   '91648:', 'ldrb w8, [x21, #8]',
                   'b.ne 916a4 ', 'strb wzr, [x21, #8]', 'add x2, x19, #0x320 ',
                   'mov x3, xzr ', 'b 9147c ')
    check_sequence(function_body(code, 'oplus_chg_wls_upgrade_fw_store'),
                   '6bc44:', 'CALL26 oplus_mms_get_drvdata', '6bc58:', 'cmp w8, #0x2 ',
                   'b.eq 6bcc4 ', '6bca8:', 'LDST32_ABS_LO12_NC .bss+0x3a94 ',
                   'LDST32_ABS_LO12_NC .bss+0x3a98 ', 'cmp w8, w9 ', 'b.lt 6be10 ',
                   '6bcc8:', 'add x2, x0, #0x320 ', 'strb w8, [x23, #988]',
                   'system_wq', '6bce0:', 'CALL26 queue_delayed_work_on',
                   '6bce8:', 'LDST32_ABS_LO12_NC .bss+0x3a90 ')
    # Offset +800 also appears in an unrelated wired worker. Keep the
    # owning function in the evidence along with the cancellation target.
    check_sequence(function_body(code, 'oplus_wired_plugin_work'),
                   '8c6c:', 'add x0, x19, #0x430 ', 'CALL26 cancel_delayed_work_sync',
                   '8c74:', 'add x0, x19, #0x320 ', 'CALL26 cancel_delayed_work_sync')
    check_sequence(function_body(code, 'battery_chg_remove'),
                   'CALL26 debugfs_remove', 'CALL26 class_unregister',
                   'CALL26 unregister_reboot_notifier', 'ldr x0, [x20, #432]',
                   '1b8d70:', 'CALL26 pmic_glink_unregister_client')
    retry = function_body(code, 'oplus_chg_wls_upgrade_fw_work')
    check_sequence(retry, '83748:', 'CALL26 get_boot_mode', '837ac:', 'str wzr, [x8]',
                   'LDST32_ABS_LO12_NC .bss+0xb5c8 ', '8398c:', 'mov w21, w0 ',
                   '83a90:', 'tbnz w21, #31, 83ac4 ', '83abc:', 'str wzr, [x23, #104]',
                   '83acc:', 'ldr w9, [x22]', 'LDST32_ABS_LO12_NC .bss+0xb5c8 ',
                   'add w3, w9, #0x1 ', '83adc:', 'str w3, [x22]',
                   'LDST32_ABS_LO12_NC .bss+0xb5c8 ', 'b.ge 83cd0 ', 'b.lt 83cf8 ',
                   '83af8:', 'str wzr, [x22]', 'LDST32_ABS_LO12_NC .bss+0xb5c8 ',
                   '83ce8:', 'CALL26 _printk', '83cec:', 'ldr w3, [x22]',
                   'LDST32_ABS_LO12_NC .bss+0xb5c8 ', 'b.ge 83aec ')
    # The +0xed0 initializer queues three other works on system_wq.
    # The +0x320 worker can reach an upgrade helper and requeue itself.
    check_sequence(function_body(code, 'oplus_chg_wls_driver_probe'),
                   '7aa28:', 'ADD_ABS_LO12_NC .text+0x8371c ', 'str x8, [x19, #824]',
                   'ADD_ABS_LO12_NC .text+0x83d58 ', 'str x9, [x19, #4360]',
                   'ADD_ABS_LO12_NC .text+0x83d70 ', 'str x8, [x19, #1096]')
    check_sequence(function_body(code, 'oplus_chg_wls_mms_init_work'),
                   '86e14:', 'system_wq', 'sub x2, x19, #0xbb0 ', '86e24:',
                   'CALL26 queue_delayed_work_on', 'system_wq', 'add x2, x19, #0x220 ',
                   '86e38:', 'b 86ca8 ')
    check_sequence(function_body(code, 'oplus_chg_wls_upgrade_fw_work'),
                   '8373c:', 'mov x19, x0 ', '838e8:', 'CALL26 oplus_chg_wls_rx_upgrade_firmware_by_buf_raw',
                   '8398c:', 'CALL26 oplus_chg_wls_rx_upgrade_firmware_by_img_raw',
                   '83cf0:', 'cmp w3, #0x5 ', 'b.ge ', 'system_wq', 'mov x2, x19 ',
                   'mov w3, #0xfa ', '83d0c:', 'CALL26 queue_delayed_work_on')
    remove = function_body(code, 'oplus_chg_wls_driver_remove')
    require('cancel_delayed_work' not in remove, 'review wireless removal cancellation')
    check_sequence(function_body(code, 'battery_chg_probe'),
                   'mov w1, #0x2b98 ', 'CALL26 devm_kmalloc', 'mov x19, x0 ',
                   'mov w1, #0x214 ', 'CALL26 devm_kmalloc', 'str x0, [x19, #8800]',
                   'mov x0, x19 ', 'bl 1bf2cc <oplus_chg_parse_custom_dt>')
    check_sequence(function_body(code, 'battery_chg_callback'),
                   '1bdbd0:', 'ldr x0, [x0, #8800]', 'mov w1, wzr ', 'mov w2, #0x214 ', 'CALL26 memset')
    check_sequence(function_body(code, 'oplus_chg_parse_custom_dt'),
                   'mov w24, #0x16b5 ', 'add x23, x20, x24 ', 'strb w8, [x23]',
                   'strb w8, [x23, #1]', 'CALL26 of_find_property', 'strb w8, [x23, #2]')
    # Work at +0x2968 minus 0x708 reaches the pointer slot at +0x2260.
    check_sequence(body_at(code, 0x1c16a8, 'oplus_get_manu_battinfo_work'),
                   'adds x21, x0, x8 ', 'sub x22, x0, #0x708 ', 'ldr x8, [x22]',
                   'ldr x0, [x22]', 'mov w2, #0x214 ', 'CALL26 memset')
    check_sequence(function_body(code, 'oplus_sm8350_get_lpd_info'),
                   'ldr x21, [x20, #8800]', 'add x1, x21, #0x10 ', 'CALL26 memcpy',
                   'mov x0, x21 ', 'mov w2, #0x214 ', 'CALL26 memset')
    check_sequence(function_body(code, 'oplus_chg_wls_driver_probe'),
                   '79d44:', 'mov w1, #0xd0 ', 'CALL26 devm_kmalloc', 'str x0, [x19, #6408]',
                   '7a6e8:', 'ldr x1, [x19, #6408]', 'CALL26 devm_kfree', 'str xzr, [x19, #6408]',
                   'CALL26 destroy_workqueue')
    check_sequence(function_body(code, 'oplus_chg_wls_driver_remove'),
                   'ldr x1, [x20, #6408]', 'CALL26 devm_kfree', 'str xzr, [x20, #6408]',
                   'CALL26 destroy_workqueue', 'mov x1, x20 ', 'CALL26 devm_kfree')
    check_sequence(function_body(code, 'oplus_chg_ic_find_by_name'),
                   'ADD_ABS_LO12_NC .data+0x7058 ', 'CALL26 mutex_lock',
                   'ADD_ABS_LO12_NC .data+0x7088 ', 'CALL26 strcmp',
                   'sub x19, x20, #0x28 ', 'CALL26 mutex_unlock', 'mov x0, x19 ')
    check_sequence(function_body(code, 'of_get_oplus_chg_ic'),
                   'CALL26 __of_parse_phandle_with_args', 'CALL26 oplus_chg_ic_find_by_name')
    check_sequence(function_body(code, 'oplus_chg_wls_mms_init_work'),
                   'sub x20, x0, #0xed0 ', 'mov x19, x0 ', '86940:', 'CALL26 of_get_oplus_chg_ic', 'ldr x8, [x19, #2616]',
                   'str x0, [x8, #16]', '86b54:', 'CALL26 oplus_chg_ic_debug_get_func')
    check_sequence(function_body(code, 'oplus_chg_ic_unregister'),
                   'ldr x1, [x19, #248]', 'CALL26 devm_kfree', 'ldr x1, [x19, #264]',
                   'CALL26 devm_kfree', 'ADD_ABS_LO12_NC .data+0x7058 ', 'CALL26 mutex_lock',
                   'e3104:', 'add x0, x19, #0x28 ', 'CALL26 __list_del_entry_valid',
                   'tbz w0, #0, e311c ', 'str x8, [x9, #8]', 'str x9, [x8]',
                   'e3134:', 'stp x8, x9, [x19, #40]', 'CALL26 mutex_unlock',
                   'mov x0, x19 ', 'e3140:', 'CALL26 kfree')


def check_sender_and_ic_callers(code):
    check_soccp_and_ic_lifetime(code)
    check_sequence(function_body(code, 'oplus_chg_set_curr_level_to_voocphy'),
                   'mov w8, #0x16b7 ', 'ldrb w8, [x19, x8]', 'cmp w8, #0x1 ', 'b.ne 1b5a34 ',
                   'ldr w10, [x19, #272]', 'mov x8, #0x4a00000000 ', 'ldr w10, [x19, #624]',
                   'mov x8, #0x1c00000000 ', 'mov w2, #0x18 ', 'stur x8, [sp, #28]',
                   'str w10, [sp, #24]', 'bl 1b767c ')
    check_sequence(function_body(code, 'battery_chg_write'),
                   'cbz w8, 1b7714 ', 'mov w8, #0x19d8 ', 'ldrb w9, [x8, #2]',
                   'cmp w9, #0x1 ', 'b.ne 1b76c4 ', 'ldrb w8, [x8]', 'tbz w8, #0, 1b76c4 ',
                   'mov w0, wzr ', 'b 1b7700 ', 'CALL26 mutex_lock', 'CALL26 pmic_glink_write')
    for name, selector, load, reload in (
            ('oplus_chg_wls_mms_init_work', '0x1', 'ldr x0, [x8, #16]', 'ldr x0, [x9, #16]'),
            ('oplus_chg_vr_connect_check', '0x81', 'ldr x0, [x8, x22]', 'ldr x0, [x9, x22]')):
        body = function_body(code, name)
        check_sequence(body, load, 'mov w1, #' + selector + ' ', 'CALL26 oplus_chg_ic_debug_get_func',
                       'cbz x0, ', 'mov x8, x0 ', reload, 'blr x8 ')


def trace(driver):
    # This layout belongs only to the pinned ARM64 module. Validate records and
    # their relocations before reporting any possible callback connections.
    disassembly = command('objdump', '-dr', str(driver))
    check_sender_and_ic_callers(disassembly)
    require(driver.read_bytes().startswith(b'DEEP_RATIO_LIMIT_VOTER\0', 0x2bfaa8+0x7a508),
            'gauge ratio vote name')
    check_sequence(function_body(disassembly, 'oplus_ufcs_monitor_work'),
                   '60448:', '<oplus_ufcs_pdo_set>', 'tbnz w0, #31, 60480 ',
                   '60460:', '<oplus_ufcs_deep_ratio_limit_curr>')
    for name, pc, failed, skip, vote in (
            ('oplus_vooc_fastchg_work', '32d50', '337d4', '337cc', '32d9c'),
            ('oplus_ufcs_deep_ratio_limit_curr', '67000', '67088', '67080', '6704c')):
        check_sequence(function_body(disassembly, name), pc + ':', 'mov w1, #0x22 ',
                       'mov w3, #0x1 ', 'CALL26 oplus_mms_get_item_data',
                       'tbnz w0, #31, ' + failed + ' ', 'cmp w3, #0x0 ', 'b.le ' + skip + ' ',
                       '.rodata.str1.1+0x7a508 ', 'mov w2, #0x1 ', 'mov w4, wzr',
                       vote + ':', 'CALL26 vote')
    # Direct callers of the keep setter pass a literal bit in w1.
    calls = [(int(pc, 16), bit) for bit, pc in re.findall(
        r'mov\s+w1, (wzr|#0x1)\b[^\n]*\n(?:[^\n]*\n)?\s*([0-9a-f]+):\s+\w+\s+bl\s+3c238 <oplus_vooc_set_online_keep>',
        disassembly)]
    require(len(calls) == disassembly.count('3c238 <oplus_vooc_set_online_keep>\n') == 11
            and [pc for pc, bit in calls if bit == 'wzr'] ==
            [0x2e7ec, 0x32730, 0x33498, 0x35aac, 0x36ed4, 0x3a88c, 0x3ab94, 0x3c08c, 0x3c740]
            and [pc for pc, bit in calls if bit == '#0x1'] == [0x32d3c, 0x33838],
            'VOOC keep setter callers')
    check_sequence(function_body(disassembly, 'oplus_vooc_set_online_keep'),
                   '3c238:', 'ldrb w9, [x0, #2723]', 'and w8, w1, #0x1', 'cmp w9, w8',
                   'b.eq 3c314 ', 'strb w8, [x0, #2723]', 'mov w2, #0x4 ',
                   '<oplus_mms_alloc_msg>', 'cbz x0, 3c2f4 ', 'ldr x0, [x20, #16]',
                   '<oplus_mms_publish_msg>', 'tbz w0, #31, 3c2a8 ', 'CALL26 kfree',
                   '3c314:', 'ret')
    check_sequence(function_body(disassembly, 'oplus_vooc_update_online_keep'),
                   '<oplus_mms_get_drvdata>', 'ldrb w8, [x0, #2723]', 'b 38904 ',
                   '38904:', 'mov w0, wzr', 'str w8, [x19]')
    ufcs = command('objdump', '-dr', str(driver.with_name('ufcs_class.ko')))
    check_sequence(function_body(disassembly, 'battery_chg_probe'),
                   '1b8464:', 'CALL26 pmic_glink_register_client', 'str x0, [x19, #432]',
                   '1b89a8:', 'ldr x0, [x19, #432]', 'CALL26 pmic_glink_unregister_client')
    check_sequence(function_body(disassembly, 'battery_chg_remove'),
                   '1b8d6c:', 'ldr x0, [x20, #432]', 'CALL26 pmic_glink_unregister_client')
    check_sequence(function_body(ufcs, 'ufcs_set_error_flag'),
                   '65ec:', 'CALL26 _raw_spin_lock', 'add x0, x19, #0x3b0 ',
                   'mov w2, #0x4 ', 'CALL26 __kfifo_in', 'CALL26 _raw_spin_unlock',
                   'cmp w19, #0x4 ', 'b.ne 6634 ', 'add x2, x20, #0xe8 ',
                   'CALL26 queue_work_on', 'mov w0, #0xfffffff2')
    check_sequence(function_body(disassembly, 'oplus_mms_item_update'),
                   '146cc8:', 'mov w23, w2 ', '146cf4:', 'blr x8', 'CALL26 mutex_unlock',
                   '146d0c:', 'str x8, [x20, #96]', 'tbz w23, #0, 146e34 ',
                   '146d98:', 'ldrb w9, [x9, #5]', '146dc4:', 'b.le 146df4 ',
                   '146dd4:', 'cbz w11, 146dfc ', '146dfc:', 'eor w9, w9, #0x1 ',
                   '146e0c:', 'ldrb w10, [x10, #7]', 'b.ne 146e50 ',
                   'subs w10, w8, w10 ', 'cneg w10, w10, mi', 'cmp w10, w11 ',
                   'b.ge 146e40 ', 'mov w9, wzr', '146e40:', 'str w8, [x9, #104]',
                   'mov w9, #0x1 ', '146e54:', 'mov w19, w9 ', 'CALL26 _raw_write_unlock',
                   'mov w0, w19 ')
    for chip, handler, request, drop, finish in (
            ('a', '21b890', '2135f8', '213688', '2138a4'),
            ('d', '228044', '21de08', '21df18', '21e2e8')):
        check_sequence(function_body(disassembly, f'sc8547{chip}_driver_probe'),
                       'CALL26 devm_kmalloc', 'CALL26 devm_kmalloc',
                       'CALL26 __devm_regmap_init_i2c', 'CALL26 devm_pinctrl_get',
                       'ADD_ABS_LO12_NC .text+0x' + handler + ' ', 'mov x5, x19 ',
                       request + ':', 'CALL26 request_threaded_irq',
                       'CALL26 irq_to_desc', f'cbz x0, {drop} ', 'CALL26 set_cpus_allowed_ptr',
                       f'b {finish} ', drop + ':', 'mov x1, x19 ', 'CALL26 free_irq')
    check_sequence(function_body(disassembly, 'oplus_mms_set_item_enable'),
                   '1468a4:', 'strb wzr, [x9, #44]')
    strings = driver.read_bytes()[0x2bfaa8:]
    require(strings.startswith(b'deep_spec,curr_max_ma\0', 0xc8816)
            and strings.startswith(b'deep_spec,curr_limit_ma\0', 0x2de11),
            'gauge output properties')
    check_sequence(function_body(disassembly, 'oplus_gauge_parse_deep_spec'),
                   'mov w22, #0x1678 ', '.rodata.str1.1+0xc8816 ', 'add x2, x19, x22',
                   'CALL26 of_property_read_variable_u32_array', 'tbz w0, #31, 1738c8 ',
                   'mov w8, #0x2a94 ', 'str w8, [x19, x22]', 'mov w21, #0x167c ',
                   '.rodata.str1.1+0x2de11 ', 'add x2, x19, x21',
                   'CALL26 of_property_read_variable_u32_array', 'tbz w0, #31, 1738f8 ',
                   'mov w8, #0x238c ', 'str w8, [x19, x21]')
    for variant, offset in (('a', '0x110'), ('d', '0x160')):
        exit_body = function_body(disassembly, f'sc8547{variant}_cp_exit')
        check_sequence(exit_body, 'CALL26 vote', 'system_wq', 'add x2, x19, #' + offset,
                       'CALL26 queue_work_on', 'mov w0, wzr')
        require('free_irq' not in exit_body and 'cancel_work_sync' not in exit_body,
                'review pump exit lifetime')
    require(driver.read_bytes().startswith(b'deep_spec,curr_limit_ratio\0', 0x2bfaa8+0xd0466),
            'gauge item 34 filter source')
    check_sequence(function_body(disassembly, 'oplus_gauge_parse_deep_spec'),
                   '1738fc:', 'ADD_ABS_LO12_NC .rodata.str1.1+0xd0466 ',
                   'mov w2, #0x4 ', 'CALL26 of_property_count_elems_of_size',
                   'tbnz w0, #31, 173974 ', 'mov w8, #0x143c ', 'mov w3, w0 ',
                   'mov w21, w0 ', 'CALL26 of_property_read_variable_u32_array',
                   'mov w8, #0xaaab ', 'movk w8, #0xaaaa, lsl #16', 'umull x8, w21, w8',
                   'lsr x8, x8, #33', 'str w8, [x19, #5420]')
    releases = re.findall(r'([a-f0-9]+): R_AARCH64_(?:CALL|JUMP)26\s+(?:devm_)?free_irq\b',
                          disassembly)
    require(releases == ['103d18', '1040ec', '113768', '209ecc', '213690', '21df20'],
            'review IRQ release callers')
    check_sequence(function_body(disassembly, 'oplus_mms_gauge_init_work'),
                   '154684:', 'ldr w8, [x20, #5220]', 'cmp w8, #0x0 ', 'b.gt 153a34 ',
                   'ldur x0, [x20, #-152]', 'mov w1, #0x22 ', 'CALL26 oplus_mms_set_item_disable')
    check_sequence(function_body(disassembly, 'battery_chg_write'),
                   '1b76d0:', 'CALL26 mutex_lock', 'str wzr, [x19, #488]',
                   'CALL26 pmic_glink_write', 'cbz w0, 1b771c ', '1b76f0:',
                   'CALL26 mutex_unlock', '1b771c:', 'CALL26 wait_for_completion_timeout',
                   'cbz w0, 1b7744 ', '1b7754:', 'mov w0, #0xffffff92 ',
                   'b 1b76f0 ', '1b775c:', 'mov w0, wzr', 'b 1b76f0 ')
    check_sequence(function_body(disassembly, 'oplus_mms_set_item_disable'),
                   '146980:', 'strb w8, [x9, #44]')
    check_sequence(function_body(disassembly, 'oplus_mms_get_item_data'),
                   '146aa0:', 'ldrb w10, [x9, #44]', 'cmp w10, #0x1 ', 'b.ne 146b14 ',
                   '146ac4:', 'mov w0, #0xfffffdf4 ', '146c00:', 'mov w0, #0xfffffdf4 ')
    check_sequence(function_body(disassembly, 'battery_chg_probe'),
                   '1b7850:', 'mov w8, #0x300 ', 'str w8, [x0, #272]',
                   'ADD_ABS_LO12_NC .rodata+0xf89c ', 'str x8, [x19, #600]',
                   'str x8, [x19, #616]', 'mov w8, #0x31 ', 'str w8, [x19, #624]')
    check_sequence(function_body(disassembly, 'battery_chg_callback'),
                   '1bced0:', 'mov w9, #0x2880 ', 'add x20, x0, x9',
                   '1bd01c:', 'cmp w9, #0x300 ', 'b.eq 1bd360 ',
                   '1bd360:', 'cmp x2, #0x18 ', 'b.ne 1bd720 ', 'ldr w5, [x1, #20]',
                   'cbz w5, 1bd584 ', '1bd574:', 'strb w8, [x20, #649]',
                   '1bd584:', 'add x0, x0, #0x1e8 ', 'CALL26 complete')
    check_sequence(function_body(disassembly, 'oplus_vooc_probe'),
                   '2faa8:', 'ADD_ABS_LO12_NC .rodata+0x29d8 ', 'CALL26 devm_oplus_mms_register',
                   '2fabc:', 'str x0, [x19, #16]')
    check_sequence(function_body(disassembly, '__oplus_mms_register'),
                   '148488:', 'mov x19, x1 ', '148534:', 'str x19, [x22]',
                   '148698:', 'ldr x8, [x19, #16]', 'strb wzr, [x8, #44]',
                   'stur xzr, [x8, #36]', 'CALL26 __mutex_init', 'add x24, x24, #0x80 ')
    check_sequence(function_body(disassembly, 'battery_chg_write'),
                   'ldr w8, [x0, #776]', 'cbz w8, 1b7714 ', 'mov w8, #0x19d8 ',
                   'ldrb w9, [x8, #2]', 'cmp w9, #0x1 ', 'b.ne 1b76c4 ',
                   'ldrb w8, [x8]', 'tbz w8, #0, 1b76c4 ', 'mov w0, wzr',
                   'mov w22, #0x2b09 ', 'CALL26 mutex_lock', 'str wzr, [x19, #488]',
                   'strb wzr, [x19, x22]', 'CALL26 pmic_glink_write',
                   '1b7714:', 'mov w0, wzr', 'CALL26 wait_for_completion_timeout',
                   'cbz w0, 1b7744 ', 'ldrb w8, [x19, x22]', 'b.ne 1b775c ',
                   'mov w0, #0xffffffc3 ', '1b775c:', 'mov w0, wzr')
    check_sequence(function_body(disassembly, 'oplus_chg_8350_set_fv'),
                   '1cea90:', 'mov w19, w1 ', '1cead4:', 'tbz w21, #0, 1ceb28 ',
                   '1ceaf8:', 'mov w0, wzr', 'b 1cebe4 ',
                   '1ceb28:', 'add x21, x20, #0x1, lsl #12', 'ldrb w8, [x21, #2488]',
                   'tbnz w8, #0, 1ceb3c ', 'ldr w8, [x20, #6580]', 'mul w19, w8, w19',
                   '1ceb44:', 'ldr x10, [x20, #600]', 'cmp w11, #0x8 ', 'b.eq 1ceb78 ',
                   '1ceb88:', 'ldr w10, [x20, #272]', 'mov x8, #0x6800000000 ',
                   '1ceb94:', 'str w19, [sp, #20]', '1ceba8:', 'stp w8, w19, [sp, #16]',
                   '1cebc8:', 'mov w2, #0x18 ', '<battery_chg_write>')
    check_sequence(function_body(disassembly, 'sc2201_driver_remove'),
                   '211398:', 'CALL26 ufcs_device_unregister', '2113b0:', 'CALL26 disable_irq',
                   '2113cc:', 'CALL26 devm_kfree')
    check_sequence(function_body(ufcs, 'ufcs_device_unregister'),
                   '594:', 'CALL26 complete_all', 'CALL26 kthread_stop',
                   'CALL26 kthread_destroy_worker', 'CALL26 device_del', 'CALL26 put_device')
    check_sequence(function_body(disassembly, 'oplus_chg_8350_gauge_get_func'),
                   '1c3838:', 'ADD_ABS_LO12_NC .text+0x1c51dc ', 'b 1c3538 ')
    check_sequence(function_body(disassembly, 'battery_chg_probe'),
                   '1b88ec:', 'ldr x0, [x20, #760]', 'mov w21, #0x19b4 ',
                   '.rodata.str1.1+0x3af75', 'add x2, x19, x21', 'mov w3, #0x1 ',
                   'CALL26 of_property_read_variable_u32_array', 'tbz w0, #31, 1b8924 ',
                   '1b891c:', 'mov w8, #0x1 ', 'str w8, [x19, x21]')
    for provider, offset in (('sm8350', 6580), ('bq27541', 312), ('bq27z561', 296)):
        check_sequence(function_body(disassembly, 'oplus_' + provider + '_get_batt_num'),
                       'mov w0, wzr', 'ldr x8, [x8, #8]', 'ldr x8, [x8, #152]',
                       f'ldr w8, [x8, #{offset}]', 'str w8, [x1]', 'ret')
    check_sequence(function_body(disassembly, 'oplus_gauge_get_batt_num'),
                   '150ec0:', 'cbz x8, 150f28 ', 'str wzr, [sp, #4]', 'mov w1, #0x1b1 ',
                   'CALL26 oplus_chg_ic_debug_get_func', 'cbz x0, 150f14 ', '150f04:',
                   'blr x8', 'tbnz w0, #31, 150f54 ', 'ldr w0, [sp, #4]', '150f28:',
                   'mov w0, #0x1 ', '150f58:', 'b 150f18 ', '150f74:', 'b 150f28 ')
    check_sequence(function_body(disassembly, 'oplus_voocphy_notify_fastchg_work'),
                   '1ff06c:', 'ldr x0, [x19, #2560]', 'cbz x0, 1ff328 ',
                   '<oplus_chg_strategy_init>', 'ldur w8, [x19, #-240]', 'cmp w8, #0x2 ',
                   'b.ne 1ff314 ', '<oplus_gauge_get_batt_num>', 'mov w8, #0x1 ',
                   'cmp w0, #0x1 ', 'cinc x2, x8, eq', 'b 1ff318 ', '1ff314:',
                   'mov w2, #0x1 ', '1ff318:', 'ldr x0, [x19, #2560]',
                   '.rodata.str1.1+0xe1c54', '<oplus_chg_strategy_set_process_data>', '1ff328:')
    check_sequence(function_body(ufcs, 'ufcs_handshake'),
                   '592c:', 'CALL26 devm_kmalloc', 'cbz x0, 5a58 ', '5958:',
                   'CALL26 mutex_lock', 'CALL26 mutex_lock', '<ufcs_event_reset>',
                   'ldr x8, [x20, #912]', 'ldr x8, [x8, #56]', '5990:', 'blr x8',
                   '59a8:', 'str wzr, [x20, #968]', 'str xzr, [x20, #944]', 'CALL26 __wake_up')
    check_sequence(function_body(ufcs, 'ufcs_get_error_flag'),
                   '66dc:', 'add x0, x0, #0x3b0 ', 'mov w2, #0x4 ', 'CALL26 __kfifo_out',
                   'cmp w0, #0x4 ', 'b.ne 6710 ', '6720:', 'mov w0, #0xfffffff2')
    check_sequence(function_body(ufcs, 'ufcs_recv_work'),
                   '2074:', '.bss+0x1c', '20a0:', 'CALL26 ufcs_get_error_flag',
                   'tbnz w0, #31, 27d0 ', '20dc:', 'CALL26 ufcs_get_error_flag',
                   'tbnz w0, #31, 27d0 ')
    # The strategy step is a control quantity. The divisor is cp_ratio.
    require(struct.unpack_from('<10i', rodata(driver), 0xdd4c) ==
            (400, 800, 300, 600, 200, 400, 120, 300, 0, 200), 'PCC voltage step table')
    check_sequence(body_at(disassembly, 0x186d38, 'pcc_strategy_set_process_data'),
                   '187258:', '.rodata.str1.1+0xe1c54', 'CALL26 sysfs_streq',
                   '<pcc_strategy_update_cp_ratio>', '187308:', 'ldp w9, w8, [x19, #140]',
                   'ldr w10, [x19, #128]', '1873a8:', 'ldr w11, [x19, #136]',
                   'ldr w12, [x19, #148]', 'sub w11, w11, w12', 'cmp w11, #0x18f',
                   'cmp w11, #0x12b', 'cmp w11, #0xc7', 'cmp w11, #0x77',
                   '1874c8:', 'ldr w11, [x11, #4]', 'sdiv w10, w11, w10',
                   'add w9, w10, w9', 'csel w8, w9, w8, lt', 'str w8, [x19, #140]')
    check_sequence(body_at(disassembly, 0x18762c, 'pcc_strategy_update_cp_ratio'),
                   'mov w20, w1', 'CALL26 mutex_lock', 'str w20, [x19, #128]', 'CALL26 mutex_unlock')
    check_sequence(function_body(ufcs, 'ufcs_event_init'),
                   '1714:', 'str x8, [x0, #232]', '.text+0x283c', 'str x8, [x0, #256]')
    check_sequence(function_body(ufcs, 'ufcs_fifo_overflow_work'),
                   'mov w0, #0x7 ', 'mov x1, xzr', '<ufcs_send_state>', 'ret')
    check_sequence(function_body(ufcs, 'ufcs_send_state'),
                   'mov x2, x1', 'mov w1, w0', 'CALL26 atomic_notifier_call_chain')
    check_sequence(function_body(disassembly, 'oplus_ufcs_probe'),
                   '5a20c:', '.text+0x62838', 'str x8, [x19, #1872]',
                   '5a7e4:', '.text+0x685a4', 'stur x8, [x19, #168]', 'CALL26 ufcs_reg_event_notifier')
    check_sequence(function_body(disassembly, 'oplus_ufcs_event_notifier_call'),
                   'mov x3, x1', 'cmp x3, #0x7', 'b.eq 68808 ', '6880c:',
                   'add x2, x0, #0x690 ', 'b 688b4 ', '688bc:', 'CALL26 queue_work_on',
                   '688d4:', 'mov w0, #0x1 ')
    check_sequence(function_body(disassembly, 'oplus_ufcs_fifo_overflow_push_work'),
                   '62868:', '<oplus_mms_get_by_name>', '62884:', 'CALL26 kmalloc_trace',
                   '62b60:', 'mov w2, #0xb ', '<oplus_mms_alloc_str_msg>', 'CALL26 kfree',
                   '<oplus_mms_publish_msg_sync>', 'tbz w0, #31, 62ba0 ', 'CALL26 kfree')
    check_sequence(function_body(ufcs, 'ufcs_check_error_flag_all'),
                   '67a8:', 'add x0, x0, #0x3b0 ', 'mov w2, #0x14 ', 'CALL26 __kfifo_out_peek',
                   'cmp w0, #0x4 ', 'b.cc 681c ', 'lsr w9, w0, #2', 'ldr w8, [sp]',
                   'ldr w10, [sp, #16]', 'orr w8, w8, w10', '681c:', 'ldr w9, [x20, #968]',
                   'orr w8, w8, w9', 'str w8, [x19]')
    check_sequence(function_body(ufcs, 'err_flag_show'), '748:', 'CALL26 ufcs_check_error_flag_all',
                   'tbnz w0, #31, 768 ', 'ldr w3, [sp, #4]', 'CALL26 snprintf')
    for name, reg in (('ufcs_handshake', 'x20'), ('ufcs_clr_error_flag', 'x0')):
        check_sequence(function_body(ufcs, name), f'str wzr, [{reg}, #968]', f'str xzr, [{reg}, #944]')
    # Candidate charge-pump flag only. Neither board selection nor latch
    # freshness follows from the compiled SC8547 table.
    data_section = re.search(r'\]\s+\.data\s+PROGBITS\s+\w+\s+(\w+)\s+(\w+)',
                             command('readelf', '-WS', str(driver)))
    require(data_section and int(data_section[2], 16) >= 0x18f68, 'SC8547 flag section')
    flag = struct.unpack_from('<I32sI', driver.read_bytes(), int(data_section[1], 16) + 0x18f40)
    require(flag == (8, b'IBUS_OCP'.ljust(32, b'\0'), 1), 'SC8547 IBUS flag')
    # Separate IRQ path. A nonnegative transfer need not contain byte 1.
    irq_strings = command('readelf', '-p', '.rodata.str1.1', str(driver))
    require(re.search(r'\[\s*3af75\]\s+oplus,batt_num$', irq_strings, re.M), 'battery count key')
    require(re.search(r'\[\s*e1c54\]\s+cp_ratio$', irq_strings, re.M), 'PCC ratio key')
    for offset, name in (('88bbe', 'OCP_VOTER'), ('74fa2', 'hw_ocp')):
        require(re.search(r'\[\s*' + offset + r'\]\s+' + name + r'$', irq_strings, re.M),
                'SC8547A IRQ label ' + name)
    # The other handler starts at 0x43. State tests byte zero, unlike
    # the 0x41 layout. Do not treat the two +968 writes as separate sensors.
    check_sequence(body_at(disassembly, 0x228044, 'sc8547_interrupt_handler'),
                   '2280a0:', 'mov w1, #0x43 ', 'mov w2, #0x3 ',
                   'CALL26 i2c_smbus_read_i2c_block_data', 'tbnz w20, #31, 228208 ',
                   'ldrb w3, [sp, #4]', 'strb w5, [x19, #634]', 'strh w11, [x19, #632]',
                   'ldr x10, [x19, #40]', 'str w1, [x10, #968]', 'and w9, w3, #0xc0',
                   'CALL26 ufcs_set_error_flag', '228214:', 'ldr x0, [x19, #40]',
                   'CALL26 ufcs_msg_handler')
    check_sequence(body_at(disassembly, 0x21b890, 'sc8547_interrupt_handler'),
                   '21b8c0:', 'strh wzr, [sp]', 'mov w1, #0xe ', 'mov w2, #0x2 ',
                   'CALL26 i2c_smbus_read_i2c_block_data', 'mov w21, w0',
                   '21b8fc:', 'tbnz w21, #31, 21b9b0 ', 'ldrb w8, [x19, #221]',
                   'cmp w8, #0x1 ', 'b.ne 21b9bc ', 'ldrb w8, [sp, #1]',
                   'tbz w8, #3, 21b9bc ', '.rodata.str1.1+0x88bbe', 'CALL26 vote',
                   '.rodata.str1.1+0x74fa2', 'CALL26 oplus_chg_ic_creat_err_msg',
                   'CALL26 oplus_chg_ic_virq_trigger', 'CALL26 oplus_chg_ic_clean_err_msg',
                   '21b9bc:', 'ldrb w8, [x19, #218]', 'b.ne 21bad0 ',
                   'ldrb w8, [x19, #210]', 'b.ne 21bad0 ', 'strb wzr, [sp, #6]',
                   'strh wzr, [sp, #4]', 'mov w1, #0x41 ', 'mov w2, #0x3 ',
                   'CALL26 i2c_smbus_read_i2c_block_data', 'tbnz w20, #31, 21bb94 ',
                   'ldrb w5, [sp, #6]', 'ldrb w4, [sp, #5]', 'strh w13, [x19, #368]',
                   'strb w5, [x19, #370]', 'str w1, [x10, #968]', 'ldr w9, [x8, #936]',
                   'and w9, w4, #0xc0', 'cmp w9, #0x40 ', 'str w9, [x8, #936]',
                   '21bba4:', 'CALL26 ufcs_msg_handler', '21bbf0:', 'ldrb w8, [x19, #221]',
                   'b 21b938 ')
    # The two update callbacks read larger blocks than the two-byte
    # standalone current getters. Keep their transfer lengths separate.
    check_sequence(body_at(disassembly, 0x2171c8, 'sc8547_voocphy_update_data'),
                   '21732c:', 'mov w1, #0x13 ', 'mov w2, #0x4 ',
                   '217368:', 'CALL26 i2c_smbus_read_i2c_block_data',
                   'tbnz w0, #31, 2173bc ', '217418:', 'rev16 w8, w8 ',
                   '217450:', 'lsr x8, x8, #36', 'str w8, [x19, #388]')
    check_sequence(body_at(disassembly, 0x2226f8, 'sc8547_voocphy_update_data'),
                   '22276c:', 'mov w1, #0x13 ', 'mov w2, #0xa ',
                   '222774:', 'CALL26 i2c_smbus_read_i2c_block_data',
                   'tbnz w21, #31, 22280c ', '222850:', 'bfi w9, w8, #8, #4',
                   '2228a8:', 'lsr x3, x9, #33', 'str w3, [x19, #388]')
    check_sequence(body_at(disassembly, 0x2171c8, 'sc8547_voocphy_update_data'),
                   'strb wzr, [sp, #16]', 'CALL26 mutex_lock', 'add x2, sp, #0x10 ',
                   'mov w1, #0xf ', 'bl 215b84 ', 'CALL26 mutex_unlock',
                   'ldrb w8, [sp, #16]', 'b 21726c ', 'str w8, [x19, #2672]')
    check_sequence(body_at(disassembly, 0x215b84, '__sc8547_read_byte'),
                   'mov x20, x2 ', 'CALL26 i2c_smbus_read_byte_data', 'mov w19, w0 ',
                   'tbnz w0, #31, 215be0 ', 'b 215c38 ', 'strb w19, [x20]', 'mov w0, w19 ')
    check_sequence(body_at(disassembly, 0x2198c0, 'sc8547_voocphy_check_cp_int_happened'),
                   'ldr w9, [x0, #2672]', 'ADD_ABS_LO12_NC .data+0x18f40 ',
                   'ldr w8, [x19]', 'tst w9, w8 ', 'b.eq 219960 ', 'ldr w10, [x19, #36]',
                   'cbnz w10, 2199b8 ')
    check_sequence(body_at(disassembly, 0x2226f8, 'sc8547_voocphy_update_data'),
                   'bl 224390 ', 'and w8, w0, #0xff ', 'str w8, [x19, #2672]')
    check_sequence(body_at(disassembly, 0x224390, 'sc8547_voocphy_get_int_value'),
                   'strh wzr, [sp, #16]', 'str xzr, [sp, #8]', 'CALL26 mutex_lock',
                   'add x3, sp, #0x8 ', 'mov w1, #0x6 ', 'mov w2, #0xa ',
                   'CALL26 i2c_smbus_read_i2c_block_data', 'mov w20, w0 ',
                   'CALL26 mutex_unlock', 'tbnz w20, #31, 224490 ',
                   'ldrb w8, [sp, #8]', 'ldrb w9, [sp, #11]', 'ldrb w10, [sp, #15]',
                   'ldrb w0, [sp, #17]', 'strb w8, [x19, #3096]', 'add x9, x19, #0xc1e ',
                   'ldr w8, [x19, #3096]', '224438:', 'str w8, [x9]',
                   'b 2244a0 ', '224490:', 'mov w0, #0xff ')
    direct, address, indirect = extract_edges(disassembly)
    table = pointer_table(command('readelf', '-Wr', str(driver)))
    require(table.get(('.rodata', 0x29e8)) == ('.data', 0x1f78)
            and 0x1f78 + 4*128 == 0x2178, 'VOOC descriptor item base')
    require(table.get(('.data', 0x186b8)) == ('.text', 0x211378), 'SC2201 remove reference')
    for name, base, shutdown in (('sc8547a_ufcs_i2c_driver_exit', 0x18a68, 0x213e90),
                                 ('sc8547d_i2c_driver_exit', 0x190d0, 0x21e914)):
        check_sequence(function_body(disassembly, name), f'ADD_ABS_LO12_NC .data+{base:#x} ',
                       'CALL26 i2c_del_driver')
        require(('.data', base+16) not in table
                and struct.unpack_from('<Q', driver.read_bytes(), int(data_section[1], 16)+base+16)[0] == 0
                and table.get(('.data', base+32)) == ('.text', shutdown), 'SC8547 removal slots')
    require(struct.unpack_from('<I4B3i', driver.read_bytes(), int(data_section[1], 16)+0x2178)
            == (4, 0, 0, 0, 0, 0, 0, 0)
            and table.get(('.data', 0x2190)) == ('.text', 0x388c8), 'VOOC item 4 callback')
    # Static sysfs mode and operation bindings, not runtime accessibility.
    require(struct.unpack_from('<H', driver.read_bytes(), int(data_section[1], 16)+0x19658)[0] == 0o660
            and table.get(('.data', 0x19650)) == ('.rodata.str1.1', 0xebaff)
            and table.get(('.data', 0x19660)) == ('.text', 0x221198)
            and table.get(('.data', 0x19668)) == ('.text', 0x221274)
            and table.get(('.data', 0x19310)) == ('.text', 0x220ac0)
            and table.get(('.data', 0x19318)) == ('.text', 0x224f50)
            and table.get(('.data', 0x194d8)) == ('.text', 0x227dd4)
            and table.get(('.rodata', 0x8bf8 + 8*12)) == ('.rodata.str1.1', 0xbec82),
            'SC8547D tracking attribute or IBUS report route')
    check_sequence(function_body(disassembly, 'sc8547d_driver_probe'),
                   '21da44:', '.data+0x19650', '21da50:', 'CALL26 device_create_file',
                   '21da54:', 'ldr x0, [x19, #8]')
    check_sequence(function_body(disassembly, 'sc8547d_retrieve_flags'),
                   '227e04:', '<sc8547_voocphy_get_int_value>', '227e08:', 'add x1, sp, #0x4 ',
                   '227e10:', '<sc8547_get_cp_error_type>', 'cbnz w0, 227e24 ',
                   'ldr w1, [sp, #4]', '227e20:', '<sc8547_track_upload_cp_err_info>')
    check_sequence(body_at(disassembly, 0x220ac0, 'sc8547_track_upload_cp_err_info'),
                   '220b24:', '.rodata.str1.1+0x9a19e', '<oplus_mms_get_by_name>',
                   '220bfc:', 'cmp w3, #0xb ', '220c2c:', 'str w9, [x8]',
                   '220ca8:', '<track_cp_device_error_str>', '220d94:', 'mov w2, #0x1a ',
                   '<oplus_mms_alloc_str_msg>', '<oplus_mms_publish_msg_sync>',
                   'tbz w0, #31, 220dcc ', '220dc8:', 'CALL26 kfree', '220dcc:', 'mov w0, wzr')
    check_sequence(function_body(disassembly, 'oplus_vooc_remove'),
                   '306d0:', 'ldr x0, [x20, #2368]', 'CALL26 destroy_votable')
    check_sequence(function_body(disassembly, 'oplus_ufcs_remove'),
                   '5b4ec:', 'ldr x0, [x19, #192]', 'cbz x0, 5b4f8 ', 'CALL26 destroy_votable')
    require(table.get(('.data', 0x106d8)) == ('.text', 0x188590)
            and table.get(('.data', 0x191e8 + 144)) == ('.text', 0x224390),
            'monitor removal or SC8547D interrupt callback changed')
    item = 0x95f8 + 19*128
    require(struct.unpack_from('<IB', driver.read_bytes(), int(data_section[1], 16) + item) == (20, 1)
            and table.get(('.data', item + 24)) == ('.text', 0x159f24),
            'gauge register info item callback')
    sections = {int(i): s for i, s in re.findall(r'\[\s*(\d+)\]\s+(\S+)', command('readelf', '-WS', str(driver)))}
    strings = command('readelf', '-p', '.rodata.str1.1', str(driver))
    require(re.search(r'\[\s*27c10\]\s+oplus,use_vooc_phy\s*$', strings, re.M),
            'SC8547 VOOC property')
    for variant, flag, skip in (('a', 219, '213370'), ('d', 291, '21dbd8')):
        check_sequence(function_body(disassembly, f'sc8547{variant}_driver_probe'),
                       'ADD_ABS_LO12_NC .rodata.str1.1+0x27c10 ', 'CALL26 of_find_property',
                       'cmp x0, #0x0 ', 'cset w9, ne ', f'strb w9, [x19, #{flag}]',
                       f'ldrb w8, [x19, #{flag}]', 'cmp w8, #0x1 ', f'b.ne {skip} ',
                       'CALL26 oplus_register_voocphy')
    # Each driver's OF table and VOOC operations must refer to the same variant.
    constants = rodata(driver)
    require(struct.unpack_from('<I', constants, 0x29f0)[0] == 19, 'VOOC descriptor count')
    fv = struct.unpack_from('<70I', constants, 0xf89c)
    require(fv.count(8) == 1 and fv[8] == 8, 'FV property index')
    require(len(constants) > 0xdfd8+26 and 0x1a2ce4 + 4*constants[0xdfd8+26] == 0x1a2e18,
            'error item 26 dispatch')
    require(len(constants) > 0xdfd8+36 and 0x1a2ce4 + 4*constants[0xdfd8+36] == 0x1a2f18,
            'MMS error item 36 jump target')
    require(table.get(('.data', 0x177e0)) == ('.text', 0x2028e0)
            and table.get(('.data', 0x17838)) == ('.rodata', 0x11058)
            and constants.startswith(b'oplus,adsp-voocphy\0', 0x11098)
            and table.get(('.data', 0x176f8)) == ('.text', 0x20232c)
            and len(constants) > 0x111e8 + 113
            and 0x204a58 + 4 * constants[0x111e8 + 713 - 600] == 0x204ac8,
            'ADSP VOOC PHY driver or function 713 changed')
    check_sequence(function_body(disassembly, 'adsp_voocphy_probe'),
                   'ADD_ABS_LO12_NC adsp_voocphy_vinf ', 'CALL26 oplus_chglib_register_vphy',
                   'str x0, [x19, #48]', 'LDST64_ABS_LO12_NC g_voocphy_chip')
    check_sequence(function_body(disassembly, 'oplus_chglib_register_vphy'),
                   'mov x21, x1 ', 'str x21, [x0, #128]', 'ADD_ABS_LO12_NC .rodata.str1.1+0x3170d ',
                   'CALL26 of_property_read_variable_u32_array', 'tbnz w0, #31, 2048d8 ',
                   'ADD_ABS_LO12_NC .rodata.str1.1+0x5bd70 ', 'CALL26 of_property_read_variable_u32_array',
                   'ADD_ABS_LO12_NC .text+0x2049f4 ', 'str x8, [sp, #224]',
                   'CALL26 devm_oplus_chg_ic_register', 'str x0, [x21, #120]',
                   'cbz x0, 204938 ', 'CALL26 oplus_mms_wait_topic')
    check_sequence(function_body(disassembly, 'vphy_get_func'), 'cmp w1, #0x2 ', 'b.cc 204a34 ',
                   'ldrb w8, [x0, #224]', 'tbnz w8, #0, 204a34 ', 'sub w8, w3, #0x25c ',
                   'ADD_ABS_LO12_NC .rodata+0x111e8 ', 'br x10 ', 'ADD_ABS_LO12_NC .text+0x2053e4 ',
                   'ADD_ABS_LO12_NC .text+0x2053f8 ', 'ADD_ABS_LO12_NC .text+0x2053cc ')
    check_sequence(function_body(disassembly, 'vphy_init'), 'mov w9, #0x1 ', 'mov w0, #0x4 ',
                   'strb w9, [x8, #224]')
    check_sequence(function_body(disassembly, 'vphy_exit'), 'strb wzr, [x8, #224]')
    check_sequence(function_body(disassembly, 'vphy_reply_data'), 'ldrb w8, [x0, #224]',
                   'b.ne 20545c ', 'ldr x8, [x0, #8]', 'ldr x8, [x8, #152]', 'ldr x8, [x8, #48]',
                   'cbz x8, 20545c ', 'ldr x9, [x8, #128]', 'cbz x9, 20545c ',
                   'ldr x9, [x9]', 'cbz x9, 20545c ', 'blr x9 ', 'mov w0, wzr ')
    check_sequence(function_body(disassembly, 'oplus_adsp_voocphy_set_vooc_current'),
                   'CALL26 oplus_adsp_voocphy_set_curve_num', 'CALL26 complete',
                   'CALL26 oplus_adsp_voocphy_set_cool_down')
    require(re.search(r'\[\s*b5a0\]\s+oplus,vphy_ic\s*$', strings, re.M)
            and re.search(r'\[\s*fde54\]\s+oplus,dpdm_switch_ic\s*$', strings, re.M),
            'virtual PHY child properties')
    check_sequence(function_body(disassembly, 'oplus_chg_vphy_get_func'),
                   'cmp w3, #0x1 ', 'b.eq 1242a8 ', 'ADD_ABS_LO12_NC .text+0x1242b8 ')
    check_sequence(function_body(disassembly, 'oplus_chg_vphy_init'),
                   'ADD_ABS_LO12_NC .rodata.str1.1+0xfde54 ', 'CALL26 of_get_oplus_chg_ic',
                   'cbz x0, 1244bc ', 'strb w24, [x20, #224]',
                   'ADD_ABS_LO12_NC .rodata.str1.1+0xb5a0 ', 'mov x1, x23 ',
                   'CALL26 of_get_oplus_chg_ic', 'CALL26 oplus_chg_ic_set_parent',
                   'mov w1, #0x1 ', 'CALL26 oplus_chg_ic_debug_get_func',
                   'cbz x0, 124350 ', 'blr x8 ', 'tbnz w0, #31, 12435c ',
                   'b 1244fc ', 'str w0, [x19, #172]')
    check_sequence(function_body(disassembly, 'oplus_adsp_voocphy_set_cool_down'),
                   'mov w9, #0x16b7 ', 'ldrb w10, [x8, x9]', 'and w9, w0, #0xff ',
                   'orr w9, w9, w1, lsl #16', 'cmp w10, #0x1 ', 'b.ne 1b71d8 ',
                   'str w9, [sp, #20]', 'ldr w11, [x8, #272]', 'mov x10, #0x4a00000000 ',
                   'str w9, [sp, #20]', 'ldr w11, [x8, #624]', 'mov x10, #0x1c00000000 ',
                   'mov w2, #0x18 ', 'stur x10, [sp, #12]', 'str w11, [sp, #8]',
                   'bl 1b767c ', 'tbnz w0, #31, 1b7230 ')
    check_sequence(function_body(disassembly, 'battery_chg_write'),
                   'ldr w8, [x0, #776]', 'cbz w8, 1b7714 ', 'CALL26 mutex_lock',
                   'CALL26 pmic_glink_write', 'cbz w0, 1b771c ', 'CALL26 mutex_unlock',
                   '1b7714:', 'mov w0, wzr ', 'mov w1, #0x271 ', 'CALL26 wait_for_completion_timeout',
                   'cbz w0, 1b7744 ', 'mov w0, #0xffffffc3 ', 'mov w0, #0xffffff92 ')
    for variant, probe_slot, probe, match, ops, update, check, reg in (
            ('a', 0x18a70, 0x212db8, 0x115e8, 0x18b80, 0x2171c8, 0x2198c0, 'x22'),
            ('d', 0x190d8, 0x21d7e0, 0x117d0, 0x191e8, 0x2226f8, 0x224c50, 'x21')):
        require(table.get(('.data', probe_slot)) == ('.text', probe)
                and table.get(('.data', probe_slot + 0x58)) == ('.rodata', match)
                and constants.startswith(f'oplus,sc8547{variant}\0'.encode(), match + 64)
                and table.get(('.data', ops + 48)) == ('.text', update)
                and table.get(('.data', ops + 280)) == ('.text', check),
                'SC8547 driver and operations ' + variant)
        check_sequence(body_at(disassembly, probe, f'sc8547{variant}_driver_probe'),
                       f'ADD_ABS_LO12_NC .data+{ops:#x} ', f'str x8, [{reg}, #16]',
                       'CALL26 oplus_register_voocphy')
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

    require(symbol('adsp_voocphy_vinf', '.data') == (0x176f8, 232)
            and symbol('oplus_adsp_voocphy_set_vooc_current', '.text')[0] == 0x20232c
            and symbol('adsp_voocphy_probe', '.text')[0] == 0x2028e0
            and symbol('vphy_reply_data', '.text')[0] == 0x2053f8
            and re.search(r'\[\s*3170d\]\s+oplus,ic_type\s*$', strings, re.M)
            and re.search(r'\[\s*5bd70\]\s+oplus,ic_index\s*$', strings, re.M),
            'ADSP PHY operations or IC properties changed')
    require('__oplus_chg_module_start' in address['oplus_chg_modules_init'], 'no charger table')
    for offset, name in ((0xfba0, 'proc_debug_reg_read'), (0xfbb0, 'proc_debug_reg_write')):
        require(table.get(('.rodata', offset)) == ('.text', symbol(name, '.text')[0]),
                'unexpected debug register callback ' + name)
    states, size = symbol('oplus_chg_wls_rx_state_handler', '.data')
    require(size == 12 * 24, 'unexpected wireless state table')
    for index, mode in enumerate(('epp', 'epp_plus', 'fast'), 2):
        target, _ = symbol('oplus_chg_wls_rx_enter_state_' + mode, '.text')
        require(table.get(('.data', states + 24 * index)) == ('.text', target),
                'wireless entry binding ' + mode)
    # Follow class_groups through its attribute array to both accessors.
    for key, expected in (
            (('.data', 0x16780), ('.rodata', 0xfb00)),
            (('.rodata', 0xfb18), ('.data', 0x167b0)),
            (('.data', 0x167d0), ('.data', 0x168b0)),
            (('.data', 0x168b0), ('.rodata.str1.1', 0x573b5)),
            (('.data', 0x168c0), ('.text', symbol('wireless_boost_en_show', '.text')[0])),
            (('.data', 0x168c8), ('.text', symbol('wireless_boost_en_store', '.text')[0]))):
        require(table.get(key) == expected, 'wireless boost class attribute binding')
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
    data = rodata(driver)
    return dict(execution=execution_trace(disassembly), aicl=aicl_trace(driver, disassembly),
                icl_dispatch=dispatch_trace(data, disassembly, symbol), glink=glink_trace(data, disassembly, driver),
                current_limit=limit_trace(driver.parent, direct, indirect),
                usb_supply=supply_trace(driver, disassembly, table, symbol),
                backup_work=work_evidence(disassembly, offset),
                module_sha256=hashlib.sha256(driver.read_bytes()).hexdigest(),
                platform_descriptors=registered, direct_calls=checks, address_references=references,
                selected_indirect_calls=sorted(unresolved), runtime_dispatch_verified=False)


if __name__ == '__main__':
    folder = Path('/input')
    result = evaluate(sorted(folder.glob('*.ko')), json.loads(Path('/record/usb.json').read_text()))
    result['charger'] = trace(folder / (CHARGER + '.ko'))
    print(json.dumps(result, sort_keys=True, indent=2))
