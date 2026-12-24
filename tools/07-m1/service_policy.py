"""Static checks for one pinned waffle service, NDK proxy and vendor policy."""
import hashlib
import struct

from device import require

HASHES = {
    'service': '5e35db1ab37562db2bc7e683f58f495f073322145327e58ee1947884985b3e36',
    'proxy': 'cdc917f43f10dfa4858f8655f2e67226635a68f2601d314ccf0e8fe58a39d397',
    'contexts': '7c3c3a26ed2991ab539750f7efdfd233e70f01668845bf9d6b336d45d4fdc507',
    'cil': '474713ff93390accacd4c063436187527ae660b87ded2008c42f1c0e4041b10d',
}


def proxy_slots(proxy):
    """Decode grouped Android RELA records in the hash-checked .rela.dyn."""
    data = iter(proxy[44932:44928+2877])
    require(proxy[44928:44932] == b'APS2', 'proxy relocations')

    def sleb():
        value = 0
        for shift in range(0, 64, 7):
            byte = next(data)
            value |= (byte & 127) << shift
            if byte < 128:
                return value - (1 << (shift+7)) if byte & 64 else value
        raise ValueError('invalid signed relocation')

    remaining, addr = sleb(), sleb()
    while remaining:
        count, flags = sleb(), sleb()
        require(0 < count <= remaining <= 4096, 'relocation group')
        remaining -= count
        delta = sleb() if flags & 2 else None
        info = sleb() if flags & 1 else None
        if flags & 8 and flags & 4:
            sleb()
        for _ in range(count):
            addr += delta if delta is not None else sleb()
            index = (info if info is not None else sleb()) >> 32
            if flags & 8 and not flags & 4:
                sleb()
            if 0x24018 <= addr < 0x24468:
                offset, = struct.unpack_from('<I', proxy, 704+24*index)
                yield addr, proxy[12348+offset:].split(b'\0', 1)[0].decode()


def trace(service, proxy, inputs, olc):
    proc, oplus, usb = inputs.values()
    slots = dict(proxy_slots(proxy))
    methods = {}
    for slot, name, entry, paths in [
            (0x24190, 'getPsyInputCurrent', 0x2eefc, [proc]),
            (0x24220, 'getUsbInputCurrentNow', 0x313e4, [usb, oplus]),
            (0x242b8, 'queryChargeInfo', 0x315d4, [usb, oplus]),
            (0x243d0, 'getChgOlcConfig', 0x361bc, [olc]),
            (0x243d8, 'setChgOlcConfig', 0x36288, [olc])]:
        server_slot = 0x86098 + slot - 0x24018
        require(f'9BpCharger{len(name)}{name}E' in slots[slot] and
                struct.unpack_from('<Q', service, server_slot)[0] == entry, 'AIDL method slot')
        methods[name] = dict(entry=hex(entry), paths=paths)

    def word(pc):
        return struct.unpack_from('<I', service, pc)[0]

    def call(pc, target):
        require(word(pc) == 0x94000000 | ((target-pc)//4), f'call at {pc:x}')

    require(struct.unpack_from('<II', service, 0x3ef8c) == (0x90000248, 0x91026108)
            and word(0x3ef9c) == 0xf9000008, 'service vtable address point')
    for pc, path, op in [(0x2ef28, proc, 0x2ef3c), (0x31410, usb, 0x31424),
                         (0x31464, oplus, 0x31474), (0x31cd4, usb, 0x31ce4),
                         (0x31d34, oplus, 0x31d44), (0x361ec, olc, 0x3621c),
                         (0x362d8, olc, 0x362e4)]:
        adrp, add = word(pc), word(pc+4)
        pages = ((adrp >> 5 & 0x7ffff) << 2) | (adrp >> 29 & 3)
        offset = (pc & ~4095) + ((pages-0x200000) << 12) + (add >> 10 & 4095)
        require(adrp & 0x9f00001f == 0x90000000 and pages >= 0x100000 and
                add & 0xffc003ff == 0x91000000 and service.startswith(path.encode()+b'\0', offset)
                and word(pc+8) == (0x52800021 if pc == 0x362d8 else 0x2a1f03e1), 'open path/mode')
        call(op, 0x841c0)
    for pc in (0x2ef54, 0x3143c, 0x3148c, 0x31cfc, 0x31d5c, 0x36234):
        call(pc, 0x842f0)
    for pc in (0x2ef60, 0x31448, 0x31498, 0x31d08, 0x31d70):
        call(pc, 0x84300)
    call(0x2ef98, 0x84330)
    call(0x314e8, 0x84330)
    call(0x31db4, 0x843c0)
    require(service.startswith(b'usb_input_current_now=%d\n\0', 0x11977), 'report format')
    call(0x36300, 0x84320)
    # Open failure, negative read, then comparison with INT_MIN in both sysfs callers.
    for pc, expected in [(0x3142c, 0x540001c0), (0x31440, 0x37f803c0), (0x31460, 0x54000341),
                         (0x31cec, 0x54000200), (0x31d00, 0x37f80420), (0x31d24, 0x54000080)]:
        require(word(pc) == expected, 'sysfs fallback branch')
    return methods


def policy(contexts, cil):
    domain = 'hal_oplus_charger_aidl'
    pattern = r'/(odm|vendor/odm)/bin/hw/vendor\.oplus\.hardware\.charger-V[0-9]+-service'
    require([pattern, f'u:object_r:{domain}_exec:s0'] in [line.split() for line in contexts.splitlines()],
            'service file context')
    rules = set(cil.splitlines())
    require(f'(typetransition init_202504 {domain}_exec process {domain})' in rules, 'init transition')
    labels = {
        '/charger': 'vendor_proc_charger',
        '/devices/platform/soc/soc:oplus,chg_intf/oplus_chg': 'vendor_sysfs_usb_supply',
        '/devices/platform/soc/soc:qcom,pmic_glink/soc:qcom,pmic_glink:qcom,battery_charger/'
        'power_supply/usb': 'vendor_sysfs_usb_supply'}
    for path, label in labels.items():
        fs = 'proc' if path == '/charger' else 'sysfs'
        require(f'(genfscon {fs} "{path}" (u object_r {label} ((s0) (s0))))' in rules, 'label prefix')
        for kind, permissions in [('dir', 'ioctl read getattr lock open watch watch_reads search'),
                                  ('file', 'ioctl read write getattr lock append map open watch watch_reads')]:
            require(f'(allow {domain} {label} ({kind} ({permissions})))' in rules, 'vendor permission')
    require(all(name not in contexts+cil for name in ('chg_olc_config', 'input_current_now')),
            'review exact labels')
    return dict(domain=domain, genfs_prefixes=labels, effective_access_verified=False)


def audit(odm, vendor, init, child, inflate, inputs, olc):
    name = 'vendor.oplus.hardware.charger-V10-service'
    require((f'service oplus_charger_hal_service /odm/bin/hw/{name}\n'
             '    interface aidl vendor.oplus.hardware.charger.ICharger/default\n'
             '    class hal\n    user system\n    group system\n').encode() in init, 'service credentials')
    meta = odm[0]+odm[0x200000]
    require(child(meta, child(meta, child(meta, 40, 'bin'), 'hw'), name) == 53632 and
            child(meta, 40, 'lib64') == 128, 'ODM path')
    # Last partial directory block is inline after the compact inode and xattrs.
    tail = meta[0x1030:0x1030+9981-8192]
    first, = struct.unpack_from('<H', tail, 8)
    entries = list(struct.iter_unpack('<QHBB', tail[:first]))
    require(any(nid == 47463796 and tail[start:end] == b'vendor.oplus.hardware.charger-V10-ndk.so'
                for (nid, start, _, _), (_, end, _, _) in zip(entries, entries[1:])), 'proxy inode')
    selinux = child(vendor[0], child(vendor[0], 54, 'etc'), 'selinux')
    require(selinux*32 == 0x115dc80, 'SELinux directory')
    for file, offset in [('vendor_file_contexts', 0x88a5f40), ('vendor_sepolicy.cil', 0x8904000)]:
        require(child(vendor[0x1000000], selinux % 65536, file)*32 == offset, 'policy inode')

    def recover(key, chunks, inode, size, start, end, raw=()):
        def at(offset):
            local = offset % 0x200000
            return chunks[offset-local][local:local+4096]
        header = at(inode)
        require(struct.unpack_from('<H', header)[0] == 6 and
                struct.unpack_from('<I', header, 8)[0] == size, 'compressed inode')
        output = bytearray()
        for i in range(start, end):
            block = at(i*4096)
            output.extend(block if i in raw else inflate(block))
            if len(output) >= size:
                break
        data = bytes(output[:size])
        require(hashlib.sha256(data).hexdigest() == HASHES[key], key+' digest')
        return data

    service = recover('service', odm, 0x1a3000, 585944, 0x130, 0x188, (0x13e, 0x184, 0x186, 0x187))
    proxy = recover('proxy', odm, 0x5a87ae80, 168088, 0x5a68a, 0x5a695)
    contexts = recover('contexts', vendor, 0x88a5f40, 141845, 0x88b8, 0x88bf, (0x88be,))
    cil = recover('cil', vendor, 0x8904000, 2154712, 0x88c5, 0x8904)
    terms = (b'shunt', b'rsense', b'r_sense', b'rsns', b'sense_resistor', b'iin_monitor',
             b'usb_imon', b'ibus_adc')
    for blob in (service, proxy, contexts, cil):
        lower = blob.lower()
        require(not any(term in lower for term in terms), 'review possible input feedback')
    return dict(sha256=HASHES, methods=trace(service, proxy, inputs, olc),
                selinux=policy(contexts.decode(), cil.decode()), credentials=['system', 'system'],
                independent_feedback_verified=False, units_verified=False, freshness_verified=False)
