"""Pinned ARM64 regmap and WCD reset paths. Static inspection and synthetic replay only."""
import hashlib
import re
import struct

if __package__:
    from .cache import kernel_types, sync_trace
    from .charge import check_sequence, command, function_body, require
    from .protection import transfer_result
else:
    from cache import kernel_types, sync_trace
    from charge import check_sequence, command, function_body, require
    from protection import transfer_result


START, END = 0x8d8000, 0x8e2000
EXPORTS = {'get_state_synchronize_rcu': (0x1611104, 0x156880),
           'start_poll_synchronize_srcu': (0x161b598, 0x152594),
           'cond_synchronize_rcu': (0x160c664, 0x156af4),
           'poll_state_synchronize_srcu': (0x1617c5c, 0x152bdc),
           'synchronize_srcu': (0x161b748, 0x152468),
           'call_rcu': (0x160bdc4, 0x155b8c),
           'call_srcu': (0x160bdf4, 0x15230c),
           'tracepoint_srcu': (0x161c258, 0x20b7148),
           'idr_alloc_cyclic': (0x15f9530, 0xf925c0),
           '__wake_up': (0x15f35fc, 0x11327c),
           'device_del': (0x160dcf0, 0x8a820c), 'sysfs_remove_groups': (0x161b9dc, 0x44f5f4),
           'devres_destroy': (0x160eea8, 0x8b3d84),
           'devres_remove': (0x160ef08, 0x8b3c10),
           'destroy_workqueue': (0x160d6c0, 0xd0044),
           'drain_workqueue': (0x160f70c, 0xceaf8),
           'devm_request_threaded_irq': (0x15f5600, 0x1419f8),
           'mbox_send_message': (0x161444c, 0xc05990),
           'mbox_client_txdone': (0x16143f8, 0xc05870),
           'sysfs_create_file_ns': (0x161b8ec, 0x44d6e4),
           'driver_create_file': (0x160f724, 0x8afc4c),
           'devm_kmalloc': (0x160e914, 0x8b48cc),
           'generic_permission': (0x15f8aa4, 0x39b85c),
           'inode_permission': (0x15f9cec, 0x39b9fc),
           'queue_work_on': (0x15fe5d0, 0xcd870),
           '_raw_spin_unlock_irq': (0x15f3914, 0xfdcabc),
           'down_write': (0x15f5be8, 0xfd7334),
           'finish_wait': (0x15f8108, 0x113050),
           'init_wait_entry': (0x15f9c38, 0x113e54),
           'prepare_to_wait_event': (0x15fe108, 0x113e7c),
           'schedule': (0x15fef9c, 0xfd30d8),
           'unregister_rpmsg_driver': (0x1602560, 0xc12190),
           'up_write': (0x16025c0, 0x121cc4),
           'async_synchronize_full': (0x160b2b4, 0xdfcb4),
           'driver_unregister': (0x160f790, 0x8afe54),
           'klist_remove': (0x16137d4, 0xf9376c),
           'thermal_cdev_update': (0x161be2c, 0xadef64),
           'thermal_zone_unbind_cooling_device': (0x161bf10, 0xadafcc),
           'device_release_driver': (0x160dec4, 0x8ae510), 'platform_bus_type': (0x16177d0, 0x213b868),
           'devm_thermal_of_cooling_device_register': (0x160ee30, 0xadb420),
           'thermal_cooling_device_unregister': (0x161be44, 0xadb4fc),
           'devm_nvmem_cell_get': (0x160ea10, 0xc5b87c), 'devm_nvmem_cell_put': (0x15f5570, 0xc5b960),
           'nvmem_cell_put': (0x1615c64, 0xc5b9c8), 'devres_release': (0x160eef0, 0x8b3dc8),
           'devres_add': (0x160ee90, 0x8b3900), '__devres_alloc_node': (0x1606004, 0x8b373c),
           'kfree_const': (0x15fac7c, 0x2dcd24),
           'put_device': (0x161807c, 0x8a5764), 'module_put': (0x15fbda4, 0x16b6a4),
           'nvmem_del_cell_lookups': (0x1615cd0, 0xc5c998),
           'nvmem_add_cell_lookups': (0x1615c40, 0xc5c8e0),
           'nvmem_cell_get': (0x1615c58, 0xc5b6d4), 'of_nvmem_cell_get': (0x1616114, 0xc5b524),
           'trace_event_reg': (0x161c12c, 0x1efa40),
           'tracepoint_probe_unregister': (0x161c24c, 0x1d14e8),
           'tracepoint_probe_register_prio_may_exist': (0x161c240, 0x1d0ee4),
           'for_each_kernel_tracepoint': (0x1610558, 0x1d1a7c),
           'tracepoint_probe_register': (0x161c228, 0x1d1444),
           'tracepoint_probe_register_prio': (0x161c234, 0x1d1394),
           'nvmem_cell_write': (0x1615cc4, 0xc5bc78), 'nvmem_device_write': (0x1615d3c, 0xc5c728),
           'log_write_mmio': (0x161423c, 0x6d89a4), 'log_post_write_mmio': (0x161420c, 0x6d8a88),
           '__tracepoint_rwmmio_write': (0x160aa68, 0x21bfbf8),
           '__tracepoint_rwmmio_post_write': (0x160aa50, 0x21bfc40),
           '__devm_regmap_init': (0x1605f80, 0x8dab94), '__regmap_init': (0x1606664, 0x8d95c8),
           '_raw_spin_lock_irqsave': (0x15f38d8, 0xfdc85c), '_raw_spin_unlock_irqrestore': (0x15f3920, 0xfdca70),
           '__devm_regmap_init_spmi_ext': (0x1605fbc, 0x8e4000),
           'spmi_ext_register_read': (0x161b400, 0x955d1c),
           'spmi_ext_register_readl': (0x161b40c, 0x955d6c),
           'nvmem_cell_read': (0x1615c70, 0xc5ba14), 'regmap_bulk_read': (0x16187b4, 0x8de518),
           'regmap_raw_read': (0x161894c, 0x8ddbfc),
           'kmemdup': (0x15fae5c, 0x2dcf44), 'kfree': (0x15fac70, 0x2ed2c8),
           '__kmalloc': (0x15f2bb8, 0x2ece34),
           'i2c_get_dma_safe_msg_buf': (0x1611f14, 0xa6ee00),
           'i2c_put_dma_safe_msg_buf': (0x1611f98, 0xa6ee68), 'memcpy': (0x15fb654, 0xf8a820),
           'irq_to_desc': (0x16134f8, 0x138278), '_find_first_bit': (0x15f37c4, 0x6bd884),
           'enable_irq': (0x15f7c4c, 0x13acd0), 'handle_edge_irq': (0x15f914c, 0x13fc98),
           'irq_chip_retrigger_hierarchy': (0x16131c8, 0x141440), '__tasklet_schedule': (0x15f3368, 0xb3a8c),
           'free_irq': (0x15f8570, 0x13b324),
           'geni_se_rx_dma_prep': (0x15f8bf4, 0x7d90fc), 'geni_se_rx_dma_unprep': (0x15f8c00, 0x7d9288),
           'geni_se_rx_init_dma': (0x15f8c0c, 0x7d90a8), 'geni_se_tx_dma_prep': (0x15f8c24, 0x7d8f50),
           'geni_se_tx_dma_unprep': (0x15f8c30, 0x7d9250), 'geni_se_tx_init_dma': (0x15f8c3c, 0x7d8efc),
           'thermal_zone_device_disable': (0x161be98, 0xada464),
           'thermal_zone_device_unregister': (0x161bec8, 0xadbf08),
           'thermal_zone_device_update': (0x161bed4, 0xada520),
           'cancel_delayed_work_sync': (0x15f458c, 0xcf348),
           'ida_alloc_range': (0x15f950c, 0xf92c40), 'dev_set_name': (0x160db94, 0x8a56b4),
           'device_register': (0x160deb8, 0x8a5730), 'thermal_zone_device_enable': (0x161bea4, 0xada3b4),
           'thermal_of_zone_unregister': (0x161be74, 0xae0aa4),
           '__i2c_transfer': (0x15f2960, 0xa6dff4), 'i2c_transfer': (0x15f9494, 0xa6e7bc),
           'devm_thermal_of_zone_register': (0x160ee3c, 0xae13c0), 'thermal_of_zone_register': (0x161be68, 0xae0b04),
           'thermal_zone_device_register_with_trips': (0x161bebc, 0xadb6f4),
           'thermal_zone_get_zone_by_name': (0x161bf04, 0xadc138),
           'iio_channel_get': (0x16122d4, 0xc25ddc), 'iio_map_array_register': (0x16123c4, 0xc25848),
           'regcache_sync': (0x16185f8, 0x8dfeec), 'regcache_mark_dirty': (0x16185ec, 0x8e07e8),
           'regmap_read': (0x1618970, 0x8dd8ec), 'regmap_update_bits_base': (0x16189ac, 0x8dcb24)}


def board_sense_names(blob):
    # Raw DT strings include labels and node names as well as property keys.
    port = rb'(?:vbus|usbin|wired|ibus|iin|usb[-_]in)'
    fault = (rb'(?:trip|fault|ocp|efuse|shunt|over.?curr|rsns|sense.?res|oc[-_]?stat|oc[-_]?det|'
             rb'r[-_]?sample|sense[-_]?gain|oc[-_]?alert|oc[-_]?flag|'
             rb'oc[-_]?feedback|oc[-_]?readback|oc[-_]?latched|r[-_]?sense[-_]?value|'
             rb'current[-_]?sense|sense[-_]?ratio|r[-_]?meas|oc[-_]?int|oc[-_]?mon)')
    # Include comparator and mirror calibration names even without an OCP label.
    feedback = rb'(?:oc[-_]?(?:cmp|comp|sense)|current[-_]?mirror|r[-_]?ilim|sense[-_]?ppm|[um]ohms?)'
    feedback += rb'|(?:safety[-_]?cut|oc[-_]?(?:pin|warn|raw)|sense[-_]?amp|imon[-_]?ratio|mirror[-_]?gain)'
    feedback += rb'|(?:oc[-_]?(?:alarm|out|event)|current[-_]?trip|shunt[-_]?ppm|sense[-_]?factor|cs[-_]?gain)'
    feedback += rb'|(?:oc[-_]?(?:sense[-_]?en|irq[-_]?raw|comparator)|cs[-_]?ratio|sense[-_]?trim|imon[-_]?scale)'
    feedback += rb'|(?:oc[-_]?(?:status|latch|trip|notify)|shunt[-_]?gain|cs[-_]?trim|isns[-_]?scale)'
    feedback += rb'|(?:oc[-_]?(?:shutdown|cutoff|feedback|report)|cs[-_]?offset|isns[-_]?gain|imon[-_]?cal)'
    feedback += rb'|(?:oc[-_]?(?:flag|alert|detect|readout)|shunt[-_]?scale|imon[-_]?trim|isns[-_]?ratio)'
    feedback += rb'|(?:oc[-_]?(?:pending|indicator|comparator[-_]out)|cs[-_]?slope|imon[-_]?ppm|isns[-_]?cal)'
    feedback += rb'|(?:oc[-_]?(?:sticky|clear|assert|level)|isns[-_]?trim|imon[-_]?offset|shunt[-_]?cal)'
    fault = b'(?:' + fault + b'|' + feedback + b')'
    nearby = re.compile(port + rb'.{0,18}' + fault + b'|' + fault + rb'.{0,18}' + port, re.I)
    pattern = re.compile(rb'shunt|r[-_]?sense|r[-_]?sns|sense[-_]?(?:res|r[-_])|'
                         rb'(?:usb|vbus|ibus|iin|usbin|input|wired)[-_]?(?:ocp|ovp|over[-_]?current|fuse|protect|cutoff|resist|sample|ilim|r[-_]?det|cali|det[-_]?r|adc|rsh)|'
                         rb'(?:usb|vbus|ibus|iin|usbin|input|wired)[-_]?(?:e[-_]?fuse|i[-_]?sense|oc[-_]?fault|oc[-_]?irq|r[-_]?shunt|oc[-_]?latch)|'
                         rb'(?:ocp|ovp|protect)[-_]?(?:usb|vbus|wired|iin)|(?:micro|milli)[-_]?ohm|'
                         rb'(?:ibus|iin|usbin|usb[-_]in)[-_]?(?:gain|scale|ratio|adc|fb|imon|trim|calib|sense|shunt)',
                         re.I)
    return {m.group() for m in re.finditer(rb'[ -~]{4,}', blob)
            if m.group() != b'earsense,tx-rx-num' and (pattern.search(m.group()) or nearby.search(m.group()))}


def check_board_sense(folder):
    for suffix, count, expected in (('dtb', 6, set()), ('dtbo', 24, {b'pm8550b_iin_fb'})):
        trees = list(folder.glob('*.' + suffix))
        require(len(trees) == count, 'review raw board inventory')
        for tree in trees:
            raw = tree.read_bytes()
            require(b'8547' not in raw.lower() and b'oplus,use_vooc_phy' not in raw and
                    (b'adsp-voocphy' in raw.lower()) == (suffix == 'dtbo') and
                    (suffix != 'dtbo' or (raw.count(b'oplus,adsp-voocphy\0') == 3 and
                                          raw.count(b'oplus,vphy_ic\0') == 1)),
                    'review SC8547 and ADSP PHY candidates in ' + tree.name)
            require(board_sense_names(raw) == expected,
                    'review input sensing labels in ' + tree.name)


def sense_literals(kernel):
    # Scan printable strings only. Keep real occurrences of rsense inside driver names
    # but exclude the unrelated network statistics field CarrierSenseErrors.
    pattern = re.compile(rb'shunt|rsense|sense[-_ ]?resist|iin_fb|ibus_adc|usbin[-_]imon|'
                         rb'r_sns|ibus_sense|iin_ratio|ibus_ratio', re.I)
    return [m.group() for m in re.finditer(rb'[ -~]{5,}', kernel)
            if m.group() != b'CarrierSenseErrors' and pattern.search(m.group())]


def mmio_hooks(kernel):
    # Static event descriptors are available to these consumers. They do not
    # identify a registered subscriber or an active BPF program.
    base = 0xffffffc008000000
    require(kernel.startswith(b'rwmmio\0', 0x11a5980) and
            struct.unpack_from('<4Q', kernel, 0x21aeb08) ==
            tuple(base+x for x in (0x11a5980, 0x6d8374, 0x6d844c, 0x1efa40)), 'MMIO event class')
    for event, raw, tp in [(0x211b920, 0x21d4100, 0x21bfbf8), (0x211b9b0, 0x21d4120, 0x21bfc40)]:
        require(struct.unpack_from('<QQ', kernel, event+16) == (base+0x21aeb08, base+tp)
                and struct.unpack_from('<QQII', kernel, raw) == (base+tp, base+0x6d8938, 5, 0),
                'MMIO event and raw trace map')
    # The enumeration loop resolves PREL32 entries against each slot before
    # invoking the supplied callback. Discovery alone does not register a probe.
    trace_slots = {p + struct.unpack_from('<i', kernel, p)[0]: p
                   for p in range(0x15e43e8, 0x15e5d30, 4)}
    require([trace_slots.get(tp) for tp in (0x21bfbf8, 0x21bfc40)] == [0x15e4f84, 0x15e4f88],
            'MMIO enumeration slots')
    # Jump-label entries have three independently relative fields. Only the
    # on-disk state is known. Live patching and callback registration are external.
    for entry, site, trace, load in [(0x15d9068, 0x6d89b8, 0x21bfbf8, 0xf9461d14),
                                     (0x15d9078, 0x6d8a9c, 0x21bfc40, 0xf9464114)]:
        code, target, key = struct.unpack_from('<iiq', kernel, entry)
        require((entry+code, entry+4+target, entry+8+key) == (site, site+24, trace+8),
                'MMIO trace jump label')
        require(struct.unpack_from('<Q', kernel, trace+64)[0] == 0, 'initial MMIO callbacks')
        for offset, words in [(0, (0xd503201f,)), (20, (0xd65f03c0,)),
                              (100, (0xf000d728, load, 0xb4000214, 0xf9400288)),
                              (160, (0xd63f0100, 0xf8418e88, 0xb5fffe48))]:
            require(struct.unpack_from(f'<{len(words)}I', kernel, site+offset) == words,
                    'MMIO trace dispatch')


def stage_kernel(kernel, dest):
    """Resolve both signed PREL32 offsets relative to their own entry fields."""
    # Both displacements in the reason-3 warning entry are field-relative.
    entry = 0x21eb7dc
    require(len(kernel) >= entry+12, 'missing firmware warning entry')
    pc, name, line, flags = struct.unpack_from('<iiHH', kernel, entry)
    path = entry+4+name
    require(entry+pc == 0x6c274c and path == 0x1533371 and (line, flags) == (28, 0x909)
            and kernel.startswith(b'../../../../../../kernel/oneplus/sm8650/lib/refcount.c\0', path)
            and kernel[entry+pc:entry+pc+8] == bytes.fromhex('000021d40e000014'),
            'firmware warning target or continuation changed')
    require(len(kernel) >= END and kernel[56:60] == b'ARMd', 'wrong ARM64 kernel')
    event_exports = {'of_platform_device_create': (0x15fced8, 0xbf38dc),
                     'device_add_groups': (0x160dc78, 0x8a6ecc),
                     'device_remove_groups': (0x160def4, 0x8a6eec),
                     'netlink_broadcast': (0x15fc6e0, 0xd9ee1c),
                     'skb_queue_purge': (0x16001a8, 0xcef6a8),
                     'skb_free_datagram': (0x160010c, 0xcf6468),
                     'sysfs_create_groups': (0x161b910, 0x44f3c0),
                     'add_uevent_var': (0x160af84, 0xf961e0),
                     'mutex_lock': (0x15fbf90, 0xfd4324),
                     'mutex_unlock': (0x15fbfc0, 0xfd4430),
                     'get_device': (0x1611008, 0x8a5690),
                     'class_find_device': (0x160c070, 0x8b03d8),
                     'device_unregister': (0x160df9c, 0x8a86ac),
                     'klist_iter_exit': (0x161378c, 0xf939ac),
                     'kobject_put': (0x15faeb0, 0xf94770),
                     'queue_delayed_work_on': (0x15fe5b8, 0xcded8),
                     'del_timer': (0x15f4eec, 0x17a2ec),
                     'sk_free': (0x15ffe9c, 0xce49c0),
                     'skb_queue_tail': (0x16001b4, 0xcef820),
                     'skb_recv_datagram': (0x16001cc, 0xcf6394),
                     'device_destroy': (0x160dcfc, 0x8a911c),
                     'device_remove_file': (0x160dedc, 0x8a66bc),
                     'kobject_del': (0x15fae80, 0xf94b5c),
                     'sysfs_remove_file_ns': (0x161b9ac, 0x44dab8),
                     'simple_strtol': (0x15ffd40, 0xfaa428),
                     'complete': (0x15f47cc, 0x1126cc),
                     'remove_proc_entry': (0x15fea50, 0x43d824),
                     'wait_for_completion': (0x1602ff8, 0xfd3724),
                     'cancel_work_sync': (0x160be00, 0xcef28),
                     'wait_for_completion_killable_timeout': (0x1603040, 0xfd3b58),
                     'complete_all': (0x15f47d8, 0x1127b8),
                     'device_add': (0x160dc6c, 0x8a7418),
                     'device_bind_driver': (0x160dc9c, 0x8ad84c),
                     'kobject_uevent': (0x1613894, 0xf96670)}
    for name, (slot, entry) in {**EXPORTS, **event_exports}.items():
        require(slot + 4 <= len(kernel), 'short kernel export')
        value, label = struct.unpack_from('<ii', kernel, slot-4)
        require(slot-4+value == entry and 0 < slot+label < len(kernel)
                and kernel.startswith(name.encode()+b'\0', slot+label), 'kernel export ' + name)
    require(kernel.startswith(b"%s: removing non-empty directory", 0x14eeecc),
            'proc directory rundown warning')
    require(kernel.startswith(b'SEQNUM=%llu\0', 0x15a3997), 'uevent sequence format')
    mmio_hooks(kernel)
    # The relative entry references the early-list drain, without proving execution.
    slot = 0x1fdaf30
    require(len(kernel) >= slot+4 and slot+struct.unpack_from('<i', kernel, slot)[0] == 0x1c28394,
            'early tracepoint retirement entry')
    require(struct.unpack_from('<6Q', kernel, 0x213b160) ==
            (0xffffffc0088acaa8, 0xffffffc0091ee310, 0, 0, 0, 0),
            'driver kobject ownership callback changed')
    require(struct.unpack_from('<4Q', kernel, 0x213b220) ==
            (0xffffffc0094c0b45, 0o200, 0, 0xffffffc0088acba8)
            and kernel.startswith(b'unbind\0', 0x14c0b45), 'driver unbind attribute')
    require(struct.unpack_from('<Q', kernel, 0x213b868+80)[0] == 0xffffffc0088b24b8,
            'platform bus remove slot')
    require(kernel.startswith(b'loading\0', 0x153484b) and
            struct.unpack_from('<4Q', kernel, 0x213d2d0) ==
            (0xffffffc00953484b, 0o644, 0xffffffc0088d4dd0, 0xffffffc0088d4e48),
            'firmware loading attribute or store callback')
    # Whole reviewed basic blocks, including branches between the calls.
    for start, end, digest in (
        # kernfs per-open lock, sysfs dispatch and device attribute store.
        (0x44c1f8, 0x44c3a4, '6e04b82d69e1b3627b3ed3bb499b0e92b331f1f8bed0841a272a8e0118e6d706'),
        (0x44e250, 0x44e2b8, '8378f605282c35ad0e0eeb45a801c0f10fabcbd4be11d79da6f7a6472dd56e80'),
        (0x8aaa24, 0x8aaa64, '8cd3f280a114f477745349d62777f76e6a7d27073952f49891f21eac2848f2db'),
        (0x23c4c, 0x23d34, 'f5787d517b15f4e4629741eb0cf37af129a64acd52578c0862d0ddff7ebda776'),
        (0xfb7cbc, 0xfb7f80, '7a6563857367fc92c14acdf8b0208f88b1715db519506f1a9824aa61a623aabc'),
        (0x1538b41, 0x1538b60, '48f380b37a8dbe983084524416caf5f13f0f8d324bff6ca0bdbffbc0b1f091e3'),
        (0x153071d, 0x1530751, 'd6119e6c7fd2bfbbfde221a03ea1a827b9380166a793be3d03e42baca710ddb8'),
        (0x1548e25, 0x1548e43, '3c8e27f2a5f1c47f7c15c354d0264e3a55dd287856a8eec525a50b17b6fbaf38'),
        (0xf8b780, 0xf8b9ac, 'bb07c0605f9d24bbd42d26f1a1addac457c6f320846d63c8dd6c709f12ea3b68'),
        (0x6c26e0, 0x6c2794, 'adea5ee9fa39923d367f355c303ba0e03062c928a4a297cacaea5c95439e435d'),
        (0x6c2674, 0x6c26e0, 'ef5131024c131bcab08e93f7db5799f489aa0d7a21d838bf79c3914523ff4110'),
        # Insertion checks both neighbours and rejects a duplicate node.
        (0x6db1c0, 0x6db280, '3d324780feca8d0a287ec203224edeb80575b82c4512a5ab52bb7032abeac986'),
        # Unlink validation failures report and trap before the caller resumes.
        (0x6db284, 0x6db354, 'f663b7bcb2dcbc34243efe6308334471acb9f0fea5d6039ccafcddb9bb8fe2e3'),
        # Last reference, unlink validation and both private object release callers.
        (0x8d3744, 0x8d3898, 'a6dcb95bce1a550255bb4769a9fc71662cc1ab5dcb79bd4903af775593b27642'),
        (0x8d3d0c, 0x8d3d24, '7c266d5c9c0b85b62cb89c601ed5d7346dcea961f980c4e4b6d156578c149e60'),
        (0x8d43c0, 0x8d43dc, '1ddfab4872c9495fe76d999ffd1167a8c56996fedc169abeb72d14acd4d30d81'),
        # Name lookup, reference acquisition and caller's shared wait decision.
        (0x8d3548, 0x8d3740, 'aafd6b6adf8e438bb7eb106cede67b1ef34559fcb72d326963b076f1ca43c6c0'),
        (0x8d3d30, 0x8d3d68, '1a6d95e1804108328c73a707bcbecc0b4601b2b551c9190c43d955288c77c1fe'),
        # Firmware state +64 and completion +32 on the same private object.
        (0x8d3fa4, 0x8d3fe0, 'f043ce06bcd5518a772b6cf00170820a5717a29103b802c63ce26771f7a18508'),
        (0x8d4d20, 0x8d4d58, '535a37feca276052ee28cae431178a62c2370fa5b1f6d408d39a08712497af8b'),
        (0x8d4ef4, 0x8d4f60, 'b50214982b337c74724aaebfb6724d7fb7afb40cf3cea711b73f137ab3aa613c'),
        # Shared firmware wait and fallback wait, including timeout cleanup.
        (0x8d3d68, 0x8d3d8c, '9bc649f3a2815749ce131f1cdc532fdb98c0252c5b081c487bc1d4dd7e3d3930'),
        (0x8d3c9c, 0x8d3d28, '50e9797bda529988922d6814ca3e3cbadbd7f97e8cb29686437c1041cce60e3f'),
        (0x8d3dc4, 0x8d3dd4, '9791409fa1ba05d6e82c98945f8da27f637250dc8f622538106f9d7742bf7b8b'),
        (0x8d4038, 0x8d410c, 'b337fa24b78e01f664c8ffe403a598971831b00f2bc00d748164a3d5652afc68'),
        (0x8d43a4, 0x8d43f4, '1eafe636eed1bcc66df775fa4de0561057525acc99e9aab10efae6041f159fe5'),
        (0x8d43f8, 0x8d4578, '16432cd5ff5da226e484e99168add9d51105800e3b10aa55564d25505d54bc64'),
        (0x8d4578, 0x8d45d0, '2d38a63f968c48cdbab43e332f17129ad931cc4da1aa2bea0154c71cd8faa29d'),
        (0x8d3ab4, 0x8d3b38, '5d14dbb14d3400ec6dc8ab38f410d81be05e6d97e1c16afa6e7476d6db5ba1b7'),
        (0x8d4b64, 0x8d4bac, '0a65955a79684c836bc7dbcffe630fd5f2de501ac414cc0c9aab865e2244a9eb'),
        (0x8d4c3c, 0x8d4cd4, '03eb3e1bf7d8640663cbd3138f74b4aea6db583797c2e26cfa709362473d1734'),
        (0x8d4d00, 0x8d4d68, '15af346738ffa8102e0d6ef226bf3e05f09d7216415cd063a502e14f08056d20'),
        # Attribute removal and device destruction converge on the same kernfs walk.
        (0x8a66bc, 0x8a66e0, '4716c75754ffa3902de056e7e52aaa4d26566b4390a72877b76f91e4a4672756'),
        (0x44dab8, 0x44dadc, '667298be1ac86345d4bb7cee529778637c14cae4715e332faab595a3c9cd319b'),
        (0x44b454, 0x44b4d0, 'ebb3bfb34be6131e963326c8092c4d361e9c8b832c15d36a305a15f4f5b8f947'),
        (0x8a911c, 0x8a9170, '91791159d52d5ae72cdb1e9747a0c7764c502fdcb0540d4ab54933157edaaf15'),
        (0x8a84b0, 0x8a84c4, '67490ec43615a43366e3e140622de8ea48fbaae115569c29f08c0f6318deb0a3'),
        (0xf94b5c, 0xf94be4, 'cd840d12db69c2d126e5da91ed3206fc94fc68a8ee109797a00f4bbf80bc0bff'),
        (0x44e7a0, 0x44e7f4, 'c39a1308a19ebaaba9fb9966f7b4ea947581b36ef265060ad12485b1ab39bac9'),
        (0x44a344, 0x44a37c, '6f2c0a4dad99e31004c68eb612ae23172874f3c5012a96b4c975412dc9a6517f'),
        (0x8d4e48, 0x8d4ec0, '444d839cba00950a2e397175b9d4563edd896b2e57ac027882fe2048f47bd313'),
        (0x8d4f94, 0x8d4ffc, 'dfc3eb4e9ce66f171c8e300d8ab6e521d816dfea8ec3b25d423d1c1b51e34fc6'),
        (0xcf348, 0xcf36c, '2e42d697a62c7f2804ab92daa882ff4e472a08140a1acf56a09ae3a1f268edb7'),
        (0xcef4c, 0xcf0ec, '1044df20cde0b26c6e03673c8d5507d137b9d1256b53193aed559927938bceac'),
        (0x17a2ec, 0x17a470, 'f705567ca8315dbd5cb49e942af57a244752f6cf80c7c939fdda773177078527'),
        (0xcd930, 0xcda64, '0ca9a9fa382ac233f0cae8340379c4967726f78ee3ab800a88eb20167013cada'),
        (0xcdc50, 0xcdca0, '132ebc8f1e7926c964769d7cbce36be9a9b706e1ebba8250c070f6bac5c65c20'),
        (0xce12c, 0xce2d8, '0b79a71766b6cd645c3634771ff8850da0c97b5f6f0071312fe34c2f8ecf897f'),
        (0xcec6c, 0xced00, '13178f8ab17f88e29eba3799a57bea2faaab4a50363b6456f3e75dfa9859d81e'),
        (0xcdea8, 0xcdfe4, 'cc081711444be610837999ccdf2934ee35fe191d6aa5967569dd79141c752f02'),
        # Matched class lookup, device put and final release slot.
        (0x8b0460, 0x8b04d0, '70572b29878ee38de6dd24be785f266a8db0f695a0b851ab8803dc7769bb9cd1'),
        (0x8a5690, 0x8a56bc, 'dd8c1de16ea96927e38bda37c82f6203bef08af44d860fd9de2f3e5f236ab9a7'),
        (0x8a5764, 0x8a5784, '3efc7726b0d881eb921eab6b34f92d2bc302bbf343ca3826ff11c6b936c7d1e1'),
        (0x8a86ac, 0x8a86dc, '217b4305012ac6f27a27a0a15759254584fbcfb6f6299ffd683cecb2bd48dca3'),
        (0x8aa864, 0x8aa8c8, '2599c859c6aa15a86a2934c70ac1d66f4a074fa2d9d4b26ea2caa33fb99f3572'),
        # Global sequence allocation precedes formatting and broadcast.
        (0xf96180, 0xf961d8, 'b0a6ec1c390e79f430a8a2f48e9f941d515a3c1da8a261206241f419d6132f8c'),
        (0xf961e0, 0xf96290, '1e296efa1a1f202f660f49421fe009f6bdac014f1bbb1bd7038a66dcc3c691c8'),
        # Netlink destructor installation, final reference and deferred dispatch.
        (0xd9f8bc, 0xd9f8cc, 'b0d24bc16df1cb3704afab092eb1a0adf0b7f39b1856f9ef9b823e44302d3d04'),
        (0xda4518, 0xda4528, '22c6375a541fad7490c0dff3f9420f1ba65c2d6ed918780c418d4d63243b976d'),
        (0xd9fe98, 0xd9feb4, '71024223703125ff87a300a4d780926fc83fe31f28639b3ba544febfe2105767'),
        (0xda0538, 0xda0554, '057c902718c01333a57d4d5e3f16ea2dcadcee85b969872f8498a7782ba877f0'),
        (0xda3610, 0xda3680, 'cad2eae2ee2c08b2aa68f9220e5ee525c5ee19aa0ea3f7cdab392aeb419e4008'),
        (0xce49c0, 0xce4a38, '6adb6b5fe148903a8c436892e8817cabd494858b5725f6b20952d2ca60ae564e'),
        (0xce4a38, 0xce4b78, '2fa2c529907d133fc9951ce854b900a2fc71ea6aecd26a43629a204d57fb4df6'),
        (0xce4768, 0xce47b0, '2e26062b6382bcdf48cad03ebd07a05e7637f54286158ea6a8d61dd4dc05f251'),
        # Receive queue purge, separate queue and attribute recreation rollback.
        (0xda1500, 0xda1524, 'b68c9f0b4828baa7ec58c5dfb37f4e7e64508512637cbe0f81d99948dd068ef0'),
        (0xda19e8, 0xda19fc, 'aea4129422f20b3306b47cc4b7f37c50341f127f5b6d3282ea2b17d83d5971df'),
        (0xda33ec, 0xda3410, 'e4c96cb3754cb1f3b2f04283c4444f11fa03a6f9812567b89d9434aaaab8a852'),
        (0x44f3c0, 0x44f458, '4e16f896b9bfcad726efb86cc5200dc2e473017b4dcef2fc731c5c07b02ecb9b'),
        (0x44f5f4, 0x44f640, 'e53aea816d3e306b6ac022f84cb2b1e8da960d78c52610501686a2f203390f57'),
        # Netlink enqueue and notification, separate from receive.
        (0xd9f1d0, 0xd9f240, 'a512c238978705b64d977237d3c3ca8c2f63f650aa454f943c1a8659f7eafc70'),
        (0xda32ac, 0xda3334, 'dbdb27e9640a27059e47b1eef2ca7bf2e22d726e368813437e7e7b90b2e23f13'),
        # Failed group cleanup and netlink broadcast result normalization.
        (0x8af16c, 0x8af214, '6d197bc4d75ee36f0949e0e977b93f9c86caff06b822787cf893f1185d7268a3'),
        (0x8af0c4, 0x8af110, 'e7e47ed6c69830ab65331d0007bf4daf2160923eb3187f8387d48b3346182023'),
        (0xf961a8, 0xf961d8, '438acf8ae10cecc54de28c03e1a5ea76719a887141df54b08e5d2fd91a2f4533'),
        (0xf96460, 0xf96654, '796fe2b60eb897a1b1bec58f8f1ef1fa48450ebb06a1cd4bddc09775fe4837b9'),
        (0xf96670, 0xf96688, '5c78de9f1d7f486784bce6cc94dd8fe36a54931a04a77cfb344ddd9aeeb58e3a'),
        # Successful probe, driver +112 groups, rollback and binding.
        (0x8aef50, 0x8af030, '1f079a2a589ee4042140a4cd1359432eae9ee70dbc3f758d5fc6ac7221816fe7'),
        (0x8af078, 0x8af090, '7677b8052a8ab1bd2f2e01b61323901cf6a9b2109abcb2433f0a5eecb8f8d11e'),
        (0x8af154, 0x8af16c, 'de157f079658486a94430113c17c6244ff98ad6b18d421a9c0609b91a7210779'),
        (0x8ae37c, 0x8ae390, '125d57ba321d0914d90f3fc824bebde5a4c714ebc5e45fec8b4713ec0b06029e'),
        # OF platform registration, device_add (add) and successful binding (bind).
        (0xbf38dc, 0xbf39a0, '11699f22d197f08fa59a4246b102751e86fe1056b45d49c0a0b8f5b0713fae61'),
        (0xbf2c5c, 0xbf2c90, '3a38928c796f256bcedbefc25f669bd6c20d4546db9638d0e08ffdfff0991277'),
        (0x8a7418, 0x8a7770, '66573aacecc257fa6d0aaaed91345529a7b4bf85eac6ae07a50bbbf63705a7ba'),
        (0x8ad84c, 0x8ad89c, '7d47fb6824b046fcdd4fc49adea3cf5f316d776a43fe171cce87f4447d756bc6'),
        (0x8ad984, 0x8adaf4, 'e79c533fc6b176a0be5208502321ed8960ec333b74c0560ee23e24407a8b0dd4'),
        # Publish a replacement or remove the last probe and record grace periods.
        (0x1d15b8, 0x1d168c, "1556b783e9a09e47855a02441acb616a07b6d473ba789b4f8a3e9538cc1006ef"),
        # Copy survivors and select the synchronization path.
        (0x1d16e4, 0x1d17cc, "03e3536be0f5caabf2a8d30e48ccdb273826402d804db6aa4d05bdfe3daf7fb6"),
        # Conditional RCU and SRCU waits, then queue reclamation when ready.
        (0x1d1810, 0x1d1894, "24853ec4bc68cd000748e961833179440366778faa2774e0a19508855612e6ea"),
        # Cyclic ID allocation uses end minus one, retries from start and advances the cursor on success.
        (0xf925c0, 0xf927a8, 'cddc158c6f7434924d7b1284702266277ebbe0a02b8bbc528376ed1322e29f6a'),
        # Enable ordinary retirement and unlink each early array before call_rcu.
        (0x1c28394, 0x1c283f0, 'e1ed719d1318a9ea93e5811de0ef847c54156cfe6bc82683618ed66151baf263'),
        # Early list insertion.
        (0x1d18cc, 0x1d18e4, "cab521c65f3e56d01b0a0f3c78286981da2aa7d5513891cc23a5c37805333ad5"),
        # RCU callback queues tracepoint SRCU callback before kfree.
        (0x1d1e24, 0x1d1e74, "819f50d3fba593df68639df4d00d30d838b1fb3d803551ce700bf10d4b7d8e4a"),
        # Active reference acquisition refuses a negative count.
        (0x449384, 0x4493f8, 'e1e898a1316ff9190854f3ab06cbca3fff93be892bb340546deec6a7d640e35d'),
        # Both decrement paths wake root +72 only at the deactivation bias.
        (0x4493fc, 0x449484, '4e7f87fc8ada1081a6891d157be71801a6affc4384eff9f34993b9065fc61a6f'),
        # First indirect callback returns through active reference release.
        (0x44c0d0, 0x44c150, 'bfffd06c6433485654539861ae2990d1d11ada2e8b1cd708f4c083e29449ef9b'),
        # Second callback also releases after return, including negative status.
        (0x44c2b8, 0x44c338, 'cc2323021bf5425e9ad22515ea3f67e45c78d6dea4bbbc90a643d026e48bda7f'),
        # Missing probe array takes the -ENOENT warning path. Equal arrays skip replacement.
        (0x1d14e8, 0x1d15b8, 'ea0d5179894c44492b63ee080b386855d37dbc6c8e25d7219d62d8e160a5f442'),
        # Allocation failure branches to the in-place removal loop.
        (0x1d168c, 0x1d16e4, '3212b8ad6003a736479a4557ba28fae00a4b5768b34cf85f0e11a41542d7c769'),
        # Replace matching function/data pairs with the return stub.
        (0x1d17cc, 0x1d1810, '4d09c6a446be3cf21b4ceb2c34f3fcab745c587789de6560cd8cb09cb0cae049'),
        # Success and warning continuations release the mutex and return w19.
        (0x1d1894, 0x1d18cc, 'cbb72730019cec1b489ab9e838c259a805bc3b47e3879b6aca855d0e1f396c5e'),
        # No-op trace probe.
        (0x1d1e78, 0x1d1e7c, '110f46b5b35c069160560c6ad6786f647dd44e8760a52a46fc22dbbcd7630b91'),
        # All three unregister returns are ignored on the first last-user path.
        (0x1eee78, 0x1eeecc, 'd3206d4026efad7ab5e97e131c0790d22491ed8f3fdc5f02f6b380d36f918a47'),
        # Same on the second last-user path.
        (0x1eef40, 0x1eef94, '89bde490b724949a5998e68e9f5661a3a2ef8884b085c8e922781d00dc2b3b1e'),
        # Create endpoint with driver callback +200 before invoking probe +184.
        (0xc122e4, 0xc123ac, 'c9e7116d8708bd40f0259b5dcfc65cd2078a711d13b1641a23359ff374520258'),
        # sysfs_remove_groups walks the null-terminated array.
        (0x44f610, 0x44f634, '4af0117ebbd691030d26c630aed026b15531ea32d111637ed14f39bd0a357158'),
        # The regular attribute loop removes each name.
        (0x44f538, 0x44f598, '12044b22cb725abd8dfd760ca737146ad743b6efe592f95fdfc3b550c9cd9bba'),
        # Lookup under root write lock, then remove the matched node.
        (0x44b48c, 0x44b524, '6cc6f36f814f2e6d045d3065c925ea3892bd2c8987df166b2211efab1a2dd198'),
        # Deactivate with bias 0x80000001 and enter drain helper.
        (0x44af9c, 0x44b0c0, 'a5b6726784592c0add377b319d15607d01de07b54691c2ae5904fcc2b19a84f7'),
        # Drop root write lock, wait for bias alone, finish wait and relock.
        (0x44ae68, 0x44af14, '365f297012f70ae68af3106590a367b1fd340b3eac67b7589a09cf83d8124b13'),
        # RPMsg bus assignment and unregister wrapper.
        (0xc12164, 0xc121ac, 'cbd2a3c4c1fcc886e8a9f12b05531f68a3d638df1e22ff5fb2700ee183feb9c1'),
        # driver_unregister removes groups then detaches the driver.
        (0x8afe54, 0x8afe8c, '39daf509e2137a668fdbcdb3fe144557b705fb368190a94543af30b68fce80e0'),
        # Remove driver list entry before the detach loop.
        (0x8abd18, 0x8abdb4, 'e6f505915dc31c0c88facab85f669b5a0ddb8835ca6ca18f66ae558116c49e2a'),
        # Conditional async_synchronize_full, then detach bound devices.
        (0x8ae560, 0x8ae624, 'ccb57eb26848e27a53606bcd96458ae3d55d6744e4168afea2cbd597746bff05'),
        # Bus remove slot +80.
        (0x8ae390, 0x8ae3c4, 'd1f73ef11423a87e3c90af5923eb286a8025bf42a9a8e8a44c0f01dbc2bbadb1'),
        # RPMsg driver remove +192 before endpoint ops +0.
        (0xc124e0, 0xc12598, '28bc47b4bf6e6f39a573ae8d7026aee34c31b98b870c358f0e36b37b50f9b7f4'),
        # Work +24 callback saved, pending bit cleared by aligned store before invocation.
        (0xd3254, 0xd3408, 'd710813ab3215572f9f852529b5ea310f773d7d39043c3433734adcfcb0045e3'),
        # Unexpected pending state traps before the store.
        (0xd34c4, 0xd34cc, 'a1f4efcc70bde827378e23fae8f4bc0f06a618903fdb4af4ac262813bc350795'),
        # First decrement tests OR of remaining users before unregister.
        (0x1eee60, 0x1eee90, '9420c7df40c9f7cc1e084f08b9da9adfeb215f254cf534548397ee2600aad46b'),
        # Second decrement has the same last-user check.
        (0x1eef28, 0x1eef58, '41a3aab92bff7e02c778ad2d33f11ea25f0bc495ba284cfac8cf2a3b7892d125'),
        # Register cooling groups before publishing the device.
        (0xadb28c, 0xadb294, 'feb8f8ee9fb5858f9f22d03d339fc91a0408bd172d536dd0da7802cc091933bb'),
        # Store group array at cooling device +824 (device +800).
        (0xadce4c, 0xadceec, 'c350b2ad05b4877a2233169c8cdb8c42d70963312b81b0035a682700175e696d'),
        # Matching trip unbind precedes device_del, stats free and put_device.
        (0xadb688, 0xadb6d0, 'af0cfe2a26be1b186067c11921cf45ef1e1f5edd32408505c55ed2290af8fc66'),
        # device_del calls the attribute removal helper.
        (0x8a83dc, 0x8a83e4, '4b5e1763a984bca9e6769e081aa9a769ee2b216a4a892e533033f48f099bd751'),
        # Remove device +800 groups via sysfs_remove_groups.
        (0x8a804c, 0x8a80f0, 'f1d44dc45d69c873adeb5973b1eb73615318f5465ecfc3e3c74f51018635dc84'),
        # Free and clear cooling statistics at +952.
        (0xadcfc0, 0xadcff0, '5281ab4f2db1fa56436ffcf67fa83be9c1920dca65acceb5497328f6e0b70188'),
        # Unbind release walk, resource match, queue drain and chained work gate.
        (0x8ae400, 0x8ae438, 'af13523db62313d0e2c7898e58c57bbc6973b6a642d54663330c025b4ecb61bb'),
        (0x8b3c10, 0x8b3dc8, 'f79b1f6685cbbac64f2516e09662a73ba8af1c6ab7bd85b6fb095d1271cd3aec'),
        (0x8b3e50, 0x8b3ed8, 'b978229eaa500cc4e9fe987a1918fbab7b27bb319fd8f668e2ff73d2a7659091'),
        (0x8b4150, 0x8b4180, '7def78add24a5c200e04aeb6dc4a2ecdff6b67102d3bc527c1723e57d71ee1d9'),
        (0xd0044, 0xd0078, 'c84ab30e435c7d0f3e457d5d1fad1cdcad722c94957b3d1e5c31824442f851a3'),
        (0xceaf8, 0xceb48, '7b0e30a0ff610e1e8f51adeb8877777925e21afdfcd912d58b7a1cb5cf5185c8'),
        (0xcec04, 0xcec20, '456f010ab390be76149b82d388dc62bbafb0148cbf6c860039c7b9ab95dc32cf'),
        (0xd1b48, 0xd1bb0, 'd685fe3c35082e4dd5eb513dc30745dc3ede0db0e5accce782fc24411324dcdd'),
        # Managed IRQ registration and release, append order and detach return.
        (0x1419f8, 0x141afc, '6f9213584b6ff6d3a4f06150b7ed6551336354ba3f2d8c992e8947bf37b3d674'),
        (0x8b3900, 0x8b39b0, '6343d6ba0e99336775285d576b25965f59afd53d5160c933a1987f5bf568f8b4'),
        (0x8b3f1c, 0x8b3ff4, '0a163161acc5d23dc8115fd6e478def3f1e11fc8bdee8d3a5c2b7a57c12d4673'),
        (0x8ae624, 0x8ae634, '63031b7247045980486f0aa16d866ac58156675190a05099335f0047e941d2fd'),
        # Mailbox local completion and independent driver unbind store.
        (0xc05870, 0xc05920, '617db57cc38d4fc9d37f4e06e9a76d2bdadde529cf17564498486cd250951d79'),
        (0xc05990, 0xc05ae8, 'cfbace1a00d81120a68cdf1a48806a7c7f4df268bc443f9489176936846851cd'),
        (0x8abc6c, 0x8abc9c, '167e805bd9a1ffe6b644a0d5f434f23e8059289604567d3df865d02512cbd8e4'),
        (0x8acba8, 0x8accc8, '506d39ebeb371bf18439e289e5a5b7d033e0d4107f778cd8f3e4e1cf2fff5d6f'),
        (0x8ae538, 0x8ae560, '662617010ad1c567c10e71ac88562aeb09bee1180d725ddbe167ff9937ea8373'),
        # Driver kobject type selection and publication before attribute creation.
        (0x8abb80, 0x8abbc0, 'f5a589f80a7c9d321a3b1cd44b4b137109bbe625465b617da29166949831acfe'),
        (0xf94334, 0xf943e0, 'a5b4f8e85a74e32c86728845b16dd539611e4e11de34629dbe24aedd13d2b667'),
        # Default sysfs ownership, optional override and generic DAC checks.
        (0xf93ee0, 0xf93f28, '114c1b4848666f7eca89a7cbf2ea0b35565ccb2ab2d9e29f83192849284d3a56'),
        (0x44d4f4, 0x44d6e4, '6f56979b153f17fbb613e6a02c9e033e0a18562abdb91e29dc003c4e6effed3d'),
        (0x39b85c, 0x39b9fc, 'e6a8771f00f1f72a25a1a5fb8cb64ea1879ce9f91681b1e4b1698da5bd07157b'),
        # Managed owner, sysfs mode propagation and inode permission checks.
        (0x8b48cc, 0x8b49ac, 'd8fb86f49a736febe4aa01002fb658f3ec2eb53fd49aa126ae20dedd58d2915f'),
        (0x8afc4c, 0x8afc80, 'c8f2c4dd1c213ffc5b6ae5e4fca25c3ee0809f86af195b458d9dd1463ceadb2c'),
        (0x44d6e4, 0x44d750, 'd0760a8cc868495fa1394bf5974b7040c4e9f264ee1b862032831ce4c571200c'),
        (0x39b9fc, 0x39baf0, 'b54eafbb836186ec29c8ffface1f62bb428d106a7c15fecee7031a3a8bc6d679'),
        # Busy worker match by work, callback and queue, then list insertion.
        (0xcd8f0, 0xcd930, '09196247b1c0d31fd4f9b5e43f043e3b323e94255ec312d0ecd6c843abeeb0fc'),
        (0xcda64, 0xcdc50, 'e4decc43757e20f691390e1e1a0f34141301d5f5080d9c784c4486254c76d067'),
        # queue_work_on tests old pending bit 0 before calling the queue helper.
        (0xcd8f0, 0xcd928, '5419d2fdb02608a652b7c7c30ecebb404842f91daf1a63a9bd732b53a502ed43'),
        (0xcdb68, 0xcdb7c, '06f700c6c03aea680ebdb3476f747afa3096cf3b47c91bb53c43b7e6e41dfc9c'),
        (0xcdc7c, 0xcdc9c, '1936b5e1df1ab9dcb82cb823ec99130078da9709ca37e94db66b530451bc1858'),
        (0x43d980, 0x43d9b4, '608cd999639ceb2f58dba9ef9ee6342ee49d1ac3becad93645e28a2998591980'),
        (0x434430, 0x434514, '3ca777d9cc95bb6f1f6550ce0a7a03c58f18e3bd0172338a036e2726e40550b4'),
        (0x4354dc, 0x435620, '40856e7e48b9177e837cf046770b16b87a390fb5563f78d87764a24d70df56a4'),
        (0x43d9b4, 0x43da18, '8e2d5700c867cb198d241ea061686f8b6df471db08b1f5607ff0a0ad04df76d9'),
        (0xcd870, 0xcd8f0, '772a26464f7f22c75114cdac21d09df2c933d8db3fad10f770cc6ef5a2c9c23d'),
        # Normal enable checks bit 0 before consulting both selectors.
        (0x1efdc4, 0x1efe0c, 'ac506e8f951f183dee66931d33644a38ed01dda64b49fd9b01386a2634f85c10'),
        # Exclusive clear of bit 6 also skips acquisition when already enabled.
        (0x1effc4, 0x1effe8, '0925739eac58a07a94d2c9318f4e3ee04f9f23519c1f1906361c5043f7d767c1'),
        # First selector unconditional continuation after acquisition.
        (0x1dd258, 0x1dd274, 'eda880c203bf22f0aa8b48ffa9ae989e4fb48f01ad95463975d7b7b68009428e'),
        # Flag-gated first selector returns directly.
        (0x1dd300, 0x1dd32c, 'bd2c9883568170dfe57df8a0673bc4ac4bf80227f130a60489456b7d97898243'),
        # Toggle chooses acquire or release before forwarding original flag.
        (0x1dfc90, 0x1dfcc8, '912ce0691d8f2f07fbd1f6f8d5a95ed9a74309b3b89300db39873ea10978432e'),
        # Enabled file loop sets or clears bit 1, without testing acquire status.
        (0x1efb20, 0x1efbb8, 'f343fbb4eca5eaebd26bfb1332c1317787a12677ee584a09593bff42bd2a5423'),
        # Second loop uses bit 2.
        (0x1efc00, 0x1efc98, 'ace8e4c95c599a66e6ec575d01d4acf5d33adeafe536c3e74bf966852d04aeec'),
        # Enable path marks acquisition before attempting the event hook.
        (0x1f0094, 0x1f00c4, '0cffb5a06ad975422e26354f8d6ad7a6a188a5fad9f8b84c843471f8590fa111'),
        # Disable selects cleanup from the saved file bits.
        (0x1efe78, 0x1efebc, '3170178098646a0b54af59c5b17dc879fa2b0eeddefd34717fb6042241393bf6'),
        # Exclusive clear loops return to the disable path.
        (0x1f010c, 0x1f014c, 'c429f9a90426e1811896a2e6f33db74d6cd282da9d26b9c0e30329ddbfe37ea2'),
        # cur_state show calls ops+8. Store validates the range, takes
        # cdev+976, invokes ops+16 and unlocks on either return path.
        (0xade5d8, 0xade7e8, 'b428165233f08e4c686b001bcbcbc9e7bffd4606ae5542c99e0b86d341445b25'),
        # Outer hook success sets bits 0 and 10. Error releases by trace
        # flags and returns the error without clearing saved bits 1/2 here.
        (0x1efe38, 0x1efe5c, 'f8d09b6e9341ed9397685c5fa5ed880cf15b57907cad9ddde03a3b455c35762a'),
        (0x1eff0c, 0x1eff60, '7d553cb246826faec5183a9d45de886f1d4c1cbf21b94555686a7ecd04d11899'),
        (0x1effe8, 0x1f0018, 'f017082a14d144e93115942c0305269748e822299111c9e57dc79724b5b1840e'),
        # Cooling setter via ops +16 at 0xadeec0.
        (0xadee40, 0xadeec4, '393de0e18f2f2c7015368c4f8bad5c34d4bdfd6324413563b503fa7432373bbc'),
        # thermal_cdev_update holds the cooling device mutex at +976.
        (0xadef74, 0xadefa0, 'a3c7b9666880ccbb5c995bed70e3c81597eaea6d6c059f8e78cd8ed6e27f6fa2'),
        # Second caller holds +976 across the optional setter path.
        (0xae2bd8, 0xae2c6c, 'd8d0bae7858de957cebfc2dc77a60af6a63698415fb6c7e7420127072009c436'),
        # Third direct caller also brackets the update.
        (0xae32f0, 0xae3324, '1e9fc0a5566be0cd8d841c4ba90432016ac02783bdec6d284dd82bece24d9537'),
        # Thermal unregister conditionally unbinds matching trips.
        (0xadb674, 0xadb6a0, '87a8ad1afb35edb30eef8e7109258963c00c7b754572d4533d94ae28b1e5e149'),
        # Unbind locks the zone before the cooling device.
        (0xadafe4, 0xadb020, '8be3fb50ddbc6056c650e669d517fd0255ba37a481cc6331fd4682299795a009'),
        # Unbind releases in reverse order.
        (0xadb0bc, 0xadb0d0, '37d0e242934b73291581676b2a48cb3e349c362d56a1d20fef3e5ae405c359ec'),
        # Selector 1 and selector 2 below call the same acquisition helper.
        (0x1eecec, 0x1eecf4, 'c4a3b3c77fa9c87987bf476c0a9079ca4b94dc827baa95ee44c904363de4763c'),
        # Second counter selector.
        (0x1eeeec, 0x1eeef4, 'fee0478149ff1b54c94c300ddedbf2e110aeb4668d1dd96efd1ca3bff08c0e12'),
        # Increment under mutex. First user registers wakeup, wakeup_new, switch.
        (0x1eed10, 0x1eedc8, 'fe084ef821643aa3463479612389558e5f12b955a3e1308b473ef7b30ac94829'),
        # Failures undo earlier hooks in reverse order and join unlock without decrement.
        (0x1eedd8, 0x1eee38, '9d8caf18953a0f2fabea929300a43e50dba71a335c5f8627599124d5bcbb84b0'),
        # device_release_driver enters the common unbind path.
        (0x8ae51c, 0x8ae528, 'f4b3a6264048de8c9c2294d0ac766bb984c9adb20d7d36fdaefc7813797c4e4f'),
        # Probe error returns through the platform wrapper and device core.
        (0x8b2450, 0x8b24b4, '18276e8a49c6f45c7e70119019ff0143b56fe38a399f47ea6fc61c7a199420d7'),
        (0x8af090, 0x8af0c4, 'a80d5ef9269514a055c4293dca9f40c25d25f4cd775f9647438fcde03c76842b'),
        (0x8af110, 0x8af154, 'f1fba8bbb4c00670b87a881301a605d61b93cb413a6b2b53c67893d211ebeea7'),
        (0x8aee58, 0x8aee70, '3aab21e476fc604779473f026dddfee97ec2b593a1220d4e55cbbc1b0c804a0d'),
        # Bus +80 call at 0x8ae3bc precedes resource cleanup at 0x8ae434.
        # Device private +152 is cleared after devres, at 8ae454.
        (0x8ae438, 0x8ae458, 'd9b543953252761c74e301ef1ddcea5df1416f2497543d1b832d3f7e56689407'),
        (0x8ae390, 0x8ae438, '3d97981ada2d0f5fc067ce6051a5c7c020f7dfdf6854db188ccc9482d2fbd4cb'),
        # Platform remove tries driver -32 then -40, the latter at 0x8b251c.
        (0x8b24c8, 0x8b2530, '1a3fd09b544110d2ae764faef241efe1fae6b12e9e91b6114c5838f4c945da46'),
        # Detach resources under lock and dispatch via 0x8b4100.
        (0x8b3e74, 0x8b3ed4, '44a5867fc19b0e7c3689feb48b7b8aff41db4821d542923e75b942c455c7ef09'),
        # Release from tail via slot +16 with data +64, then free the resource.
        (0x8b411c, 0x8b4194, '42d7b76cb92a33bf726fbc6e95841fd1fd18e3953333906a70838d3a26327ca9'),
        # Managed cooling registration installs 0xadb4d8 and saves the cooling device.
        (0xadb44c, 0xadb4b8, '77885b0fbf19ed0d0c9be2700d1a609210a427eb7af852bb5754d8761b50dc64'),
        # Release callback loads the saved pointer and calls thermal_cooling_device_unregister.
        (0xadb4d4, 0xadb4fc, '0ca41c566782cdcb91749ed0700c5c0e50679167232d2f8ab505db1cf08ee2cf'),
    ):
        require(hashlib.sha256(kernel[start:end]).hexdigest() == digest, f'kernel lifecycle at {start:x}')
    base = 0xffffffc008000000
    require(kernel.startswith(b',\0', 0x15059f7) and kernel.startswith(b'nousertaint\0', 0x1530753)
            and hashlib.sha256(kernel[0x1c1db48:0x1c1dc30]).hexdigest() ==
            'f2830337446a65025033431d0a40f29879c238a97a0f347857e781dec524739f',
            'early panic_on_taint parse and mask')
    # Conversion callbacks and the two panic_on_warn integer bounds.
    require(struct.unpack_from('<2Q', kernel, 0x202f8a8+48) == (base+0x101be98, base+0x101be9c)
            and struct.unpack_from('<2I', kernel, 0x101be98) == (0, 1)
            and hashlib.sha256(kernel[0xb7558:0xb76e8]).hexdigest() ==
            '63b033591673b63e51e6fef7ea6b6053be401966d8be215952ab105f881e1967',
            'warning runtime conversion and bounds')
    # Generic sysctl helpers select the conversion callbacks before dispatch.
    for start, end, digest in (
            (0xb7244, 0xb7254, '731892f601b1861b5c9788bc635c0001fc3be3f5958af825467a55fa6259d615'),
            (0xb73c0, 0xb7400, '1fb159097dfbaf12294a8cb86b1367987c3a10aed3ea68bdb0d568f5936ef456'),
            (0xb8ac4, 0xb8ad4, 'd14f8e6455dab17060bdc2b6ad9c8e1a87ce71c3f01b01731869a7479e6d025e'),
            (0xb8bc8, 0xb8c38, '0ed2e5bb0f5177cc9c1f95f8a12e927713ebe01d83a96bbc1f501ae053f322dd'),
    ):
        require(hashlib.sha256(kernel[start:end]).hexdigest() == digest, 'warning converter dispatch')
    # The panic entry can clear the live value before masking interrupts.
    require(struct.unpack_from('<I', kernel, 0xfb7930)[0] == 0xf0008289
            and struct.unpack_from('<I', kernel, 0xfb793c)[0] == 0xb94c0d2a
            and struct.unpack_from('<II', kernel, 0xfb7950) == (0x3400004a, 0xb90c0d3f),
            'conditional panic_on_warn clear')
    # Static defaults and registration only. Both sysctl values can change.
    for entry, name, offset, data, handler in (
            (0x202f8a8, b'panic_on_warn', 0x14e5684, 0x200ac0c, 0xb75c0),
            (0x202b838, b'warn_limit', 0x150eab2, 0x200ac10, 0xb7558)):
        require(kernel.startswith(name+b'\0', offset)
                and struct.unpack_from('<QQIIQQ', kernel, entry) ==
                (base+offset, base+data, 4, 0o644, 0, base+handler)
                and kernel[data:data+4] == bytes(4), 'warning sysctl source')
    require(kernel.startswith(b'panic_on_taint\0', 0x1fd08e5)
            and struct.unpack_from('<3Q', kernel, 0x1fd9dd0) ==
            (base+0x1fd08e5, base+0x1c1db48, 1), 'early taint option')
    require(struct.unpack_from('<Q', kernel, 0x217e168+80)[0] == base+0xc124e0
            and kernel.startswith(b'rpmsg\0', 0x1581466)
            and struct.unpack_from('<Q', kernel, 0x217e168)[0] == base+0x1581466, 'RPMsg bus remove')
    require(struct.unpack_from('<Q', kernel, 0x21673d0)[0] == base+0x121f4f8
            and struct.unpack_from('<Q', kernel, 0x121f4f8+24)[0] == base+0x21676d0
            and struct.unpack_from('<QQ', kernel, 0x21676d0+16) == (base+0x2167730, 0),
            'cooling attribute group')
    require(struct.unpack_from('<4Q', kernel, 0x2167730) ==
            (base+0x1599807, 0o644, base+0xade5d8, base+0xade67c)
            and kernel.startswith(b'cur_state\0', 0x1599807), 'cooling sysfs attribute')
    for descriptor, label in [(0x21b3fd0, b'sched_switch'), (0x21b3f88, b'sched_wakeup_new'),
                              (0x21b3f40, b'sched_wakeup')]:
        name = struct.unpack_from('<Q', kernel, descriptor)[0] - 0xffffffc008000000
        require(0 < name < len(kernel) and kernel.startswith(label+b'\0', name), 'scheduler hook target')
    # The tasklet scheduled at 0x13e3d0 uses this static object. Pin its initial
    # callback to the same kernel image base, without interpreting runtime pointers.
    require(struct.unpack_from('<Q', kernel, 0x20a8850+24)[0] == 0xffffffc008000000 + 0x13e434,
            'IRQ resend tasklet callback')
    require(kernel.startswith(b'thermal_zone%d\0', 0x151c00e), 'thermal device name')
    lower = kernel.lower()
    require(not any(term in lower for term in (b'input_current_now', b'oplus_usb_node_add',
                b'oplus_usb_node_delete', b'vbus_ocp', b'usbin_ocp', b'usbin_shunt', b'vbus_fuse',
                b'ibus_sample_resistor', b'input_shunt_uohm', b'current_sense_resistor')),
            'review kernel USB attribute or protection provider')
    del lower
    require(not sense_literals(kernel), 'review kernel input feedback strings')
    kernel_types(kernel)
    require(kernel.startswith(b'io-channel-names\0', 0x14c33db) and
            kernel.startswith(b'io-channel-ranges\0', 0x15aa7ea), 'IIO property names')
    # Only aligned, immediate B/BL instructions in this image prefix. No indirect calls inferred.
    targets = {EXPORTS[name][1]: [] for name in ('tracepoint_probe_register',
               'tracepoint_probe_register_prio', 'tracepoint_probe_register_prio_may_exist')}
    targets.update({pc: [] for pc in (0xadee40, 0x1eece0, 0x1eeee0, 0x1eed00, 0x1eee3c, 0x1eef04)})
    # Initial empty lookup list. Runtime module calls can populate it.
    require(struct.unpack_from('<QQ', kernel, 0x2186270) == (0xffffffc00a186270,)*2 and
            b'oplus_soc_backup' not in kernel, 'NVMEM lookup initialization')
    sites = []
    for i, (word,) in enumerate(struct.iter_unpack('<I', memoryview(kernel)[:0x1000000])):
        if word & 0x7c000000 == 0x14000000:
            target = (i + ((word & 0x3ffffff) ^ 0x2000000) - 0x2000000) * 4
            require(target not in (0xc5c8e0, 0xc5c998), 'review built-in NVMEM lookup change')
            if target in targets:
                targets[target].append(i*4)
            if target in (0xc25848, 0xc25a70):
                sites.append((i*4, target))
    require(targets == {0xadee40: [0xadef8c, 0xae2c64, 0xae3318], 0x1eed00: [0x1eecf0, 0x1eeef0],
                        0x1eece0: [0x1dd26c, 0x1dd31c, 0x1dfca8, 0x1efb74, 0x1efde4],
                        0x1eeee0: [0x1efc54, 0x1efdfc], 0x1eef04: [0x1efc68, 0x1efea8, 0x1eff3c],
                        0x1eee3c: [0x1dfcb0, 0x1efb88, 0x1efe8c, 0x1eff34],
                        0x1d1444: [0x1eed7c, 0x1eed98, 0x1eedb4, 0x1efac8],
                        0x1d1394: [0x1f0180, 0x1f019c, 0x1f3d40, 0x1f3d58, 0x1f3d7c, 0x1f3d98,
                                   0x1f3db4, 0x1f3dc8, 0x1f3de4, 0x1f3df8],
                        0x1d0ee4: [0x20dcb8]}, 'kernel trace registration branches')
    require(sites == [(0xc25a9c, 0xc25848)], 'review direct IIO map registrations')
    dest.with_name('mapping.bin').write_bytes(kernel[0xc25800:0xc26800])
    dest.with_name('bitmap.bin').write_bytes(kernel[0x6b4324:0x6b43d4])
    dest.with_name('i2c.bin').write_bytes(kernel[0xa6d000:0xa70000])
    dest.with_name('geni.bin').write_bytes(kernel[0x7d8000:0x7da000])
    dest.with_name('irq.bin').write_bytes(kernel[0x13a000:0x140000])
    dest.with_name('thermal.bin').write_bytes(kernel[0xada000:0xae2000])
    # Extended SPMI bus table read slot at +56. The low-address loop tests
    # the start of each chunk, not its end. Errors exit before cursor advance.
    require(struct.unpack_from('<Q', kernel, 0x11f04e8+56)[0] == 0xffffffc008000000+0x8e4394,
            'SPMI extended bus read slot')
    # Cell read, indirect provider call, regmap bulk and raw paths. Lock slots
    # bracket individual operations. The actual runtime binding is unobserved.
    for pc, words in {
        # SPMI ext -> devm -> regmap init. Check custom, hardware, fast and raw lock branches.
        0x8e4024: (0x97ffdadc,), 0x8dabf4: (0x97fffa75,),
        0x8d95e8: (0xaa0103f3,), 0x8d9608: (0xaa0303f5,),
        0x8d963c: (0x394142a8, 0x7100051f, 0x540001c1),
        0x8d967c: (0xf9402ea8, 0xb4000188),
        0x8d96b0: (0x3944b2a8, 0x7100051f, 0x540001e1),
        0x8d96f4: (0xb4000073, 0x39400268, 0x37000088, 0x3942a2a8, 0x7100051f,
                   0x54000181, 0x3944b6a8, 0xb900029f, 0x7100051f, 0x54000301),
        # Install wrappers at map +48/+56. Save and restore irq flags via map +8.
        0x8d9778: (0xb0000008, 0x91104108, 0xb0000009, 0x91110129, 0xa9032688, 0xf9002294),
        0x8da424: (0x941c090e, 0xf9000660), 0x8da44c: (0xf9400401, 0x941c0988),
        0x8e4018: (0x90004861, 0x9113a021), 0x8e4394: (0xf100085f, 0x54000661),
        0x8e43b4: (0x79400036, 0xaa0403f3, 0xaa0303f4, 0xaa0003f5, 0x7103fedf, 0x54000248),
        0x8e43d0: (0x52800218, 0xf100427f), 0x8e43e0: (0x9a983277,),
        0x8e43ec: (0x9401c64c, 0x350002e0, 0x0b1702d6, 0x8b170294, 0xcb170273,
                   0x12003ec8, 0x7103fd1f, 0x54000048, 0xb5fffe53),
        0x8e4410: (0xb40001d3, 0x52800118, 0xf100227f), 0x8e4424: (0x9a983277,),
        0x8e4430: (0x9401c64f, 0x350000c0, 0xeb170273, 0x0b1702d6, 0x8b170294, 0x54fffea1),
        0x955d1c: (0xd1004468, 0xb100411f, 0x54000062, 0x128002a0),
        0x955d50: (0x52800401, 0xaa0803e0, 0x97ffff63),
        0x955d6c: (0xd1002468, 0xaa0303e5, 0xb100211f, 0x54000062, 0x128002a0),
        0x955da0: (0x52800701, 0xaa0803e0, 0x97ffff4f),
        # Shared scheduler users at 0x2234d08 and +4. Both helpers take
        # the same mutex. Only a zero OR reaches all three unregister calls.
        0x1eee4c: (0xb000f640, 0x91318000, 0x94379534, 0xd0010228, 0xd001022a, 0xb94d0909,
                   0xb94d0d4a, 0x51000529, 0x2a0a012a, 0xb90d0909, 0x3500026a, 0xb000fe20,
                   0x913f4000, 0x90000001, 0x913fd021, 0xaa1f03e2, 0x97ff8997, 0x90000013,
                   0x913ea273, 0xb000fe20, 0x913e2000, 0xaa1303e1, 0xaa1f03e2, 0x97ff8990,
                   0xb000fe20, 0x913d0000, 0xaa1303e1, 0xaa1f03e2, 0x97ff898b, 0xb000f640,
                   0x91318000, 0x9437955a),
        0x1eef14: (0xb000f640, 0x91318000, 0x94379502, 0xd0010228, 0xd001022a, 0xb94d0d09,
                   0xb94d094a, 0x51000529, 0x2a09014a, 0xb90d0d09, 0x3500026a, 0xb000fe20,
                   0x913f4000, 0x90000001, 0x913fd021, 0xaa1f03e2, 0x97ff8965, 0x90000013,
                   0x913ea273, 0xb000fe20, 0x913e2000, 0xaa1303e1, 0xaa1f03e2, 0x97ff895e,
                   0xb000fe20, 0x913d0000, 0xaa1303e1, 0xaa1f03e2, 0x97ff8959, 0xb000f640,
                   0x91318000, 0x94379528),
        # Managed acquire installs release +0xc5b918. Explicit release
        # matches pointer identity. Both put paths drop provider references.
        0xc5b898: (0x90000000, 0x91246000, 0x900046e4, 0x91205884, 0x52800101, 0x52819802,
                   0x12800003, 0x97f15fa2, 0xb4000160, 0xaa0003f5, 0xaa1303e0, 0xaa1403e1,
                   0x97ffff83, 0xaa0003f4, 0xb140041f, 0x540000c9, 0xaa1503e0, 0x97f15ffc,
                   0x14000007, 0x92800174, 0x14000005, 0xaa1303e0, 0xaa1503e1, 0xf90002b4,
                   0x97f16002, 0xaa1403e0),
        0xc5b928: (0xf9400033, 0xa9400268, 0xf9401114, 0xb4000040, 0x97da04fb, 0xaa1303e0,
                   0x97da4662, 0xaa1403e0, 0x97fffe96),
        0xc5b96c: (0xaa0103e3, 0x90000001, 0x91246021, 0x90000002, 0x91268042, 0x97f16112,
                   0x35000080, 0xa8c17bfd, 0xd50323bf, 0xd65f03c0, 0xd4210000, 0x17fffffc),
        0xc5b9a0: (0xb40000c1, 0xf9400028, 0xb4000088, 0xeb02011f, 0x1a9f17e0, 0xd65f03c0,
                   0x2a1f03e0, 0xd4210000),
        0xc5b9d8: (0xa9402009, 0xf9401133, 0xb40000a8, 0xaa0003f4, 0xaa0803e0, 0x97da04ce,
                   0xaa1403e0, 0x97da4635, 0xaa1303e0, 0x97fffe69),
        0xc5b3b4: (0xaa0003f3, 0x91002000, 0x97f128ea, 0xf9400260, 0x97d440b8, 0x910e9260,
                   0x1400001c),
        0xc5b43c: (0x52800029, 0xf9800011, 0x885f7c08, 0x4b09010a, 0x880bfc0a, 0x35ffffab,
                   0x7100051f, 0x54fffc40),
        # Normal attach failure preserves the error and conditionally calls
        # two helpers. Only the success edge reaches the bit-zero update.
        0x1efdd4: (0x394002a8, 0x37000408, 0xb9407ad7, 0x367800b7, 0x97fffbbf, 0x140000ab,
                   0x52800048, 0xf82832bf, 0xb9407ad6, 0x368000b6, 0x97fffc39, 0x140000ab,
                   0x52800088, 0xf82832bf),
        0x1efe40: (0x1400006a, 0x52800028, 0xf82832bf, 0x1400006d),
        0x1eff0c: (0x2a0003f3, 0x37780137, 0x37800156, 0xb9407288, 0x37480168, 0xf9400e81,
                   0x36200148, 0xb4000121, 0xf9400021, 0x14000007, 0x97fffbc2, 0x3687ff16,
                   0x97fffbf2, 0xb9407288, 0x364ffee8, 0xf9400e81, 0xd0009b40, 0x913c1c00,
                   0x94372876, 0x2a1303e0, 0x17ffffc0),
        0x1effe8: (0xf98002b1, 0xc85f7ea8, 0xb2400108, 0xc8097ea8, 0x35ffffa9, 0x17ffff94),
        # Perf failure: conditional shared cleanup, then decrement +116
        # and clear +120 when the event count reaches zero.
        0x1f4c3c: (0xb94d4ae8, 0x35000248, 0x90010215, 0x9134a2b5, 0x2a0003f4, 0xf94002a8,
                   0xaa0803e0, 0x9403c441, 0xf94006a0, 0xf90002bf, 0x9403c43e, 0xf9400aa0,
                   0xf90006bf, 0x9403c43b, 0xf9400ea0, 0xf9000abf, 0x9403c438, 0x2a1403e0,
                   0xf9000ebf, 0xb9407668, 0x71000508, 0xb9007668, 0x54000121, 0xf9403e68,
                   0x2a0003f4, 0xaa0803e0, 0x9403c42e, 0x2a1403e0, 0xf9003e7f, 0x14000002),
        # Lookup removal takes the insertion lock, validates links, then
        # overwrites the removed entry links on either validation outcome.
        0xc5c9b0: (0xaa0003f4, 0xd000a940, 0x91090000, 0xaa0103f3, 0x940dde59, 0xb40002b3,
                   0xd2802016, 0xaa1f03e8, 0x52800035, 0xf2fbd5b6, 0x52800617, 0x14000007,
                   0x93407ea8, 0x91008ac9, 0x110006b5, 0xa9022716, 0xeb08027f, 0x54000129,
                   0x9b175118, 0x91008300, 0x97e9fa21, 0x3607fee0, 0xa9422309, 0xf9000528,
                   0xf9000109, 0x17fffff3, 0xd000a940, 0x91090000, 0x940dde84),
        # Normal and perf callers load class +24 and check the target type.
        0x1efa3c: (0x90ff28b4,),
        0x1efe0c: (0xf9400a88, 0xaa1403e0, 0x2a1f03e1, 0xaa1303e2, 0xf9400d08, 0xb85fc110,
                   0x72851691, 0x72b21ff1, 0x6b11021f, 0x54000040, 0xd4304500, 0xd63f0100,
                   0x35000680),
        0x1efebc: (0xf9400a88, 0xaa1403e0, 0x52800021, 0xaa1303e2, 0xf9400d08, 0xb85fc110,
                   0x72851691, 0x72b21ff1, 0x6b11021f, 0x54000040, 0xd4304500, 0xd63f0100,
                   0x350003a0),
        0x1f4a0c: (0xb9407668, 0x11000509, 0x7100011f, 0xb9007669, 0x5400056d),
        0x1f4b90: (0xf9400a68, 0xaa1303e0, 0x52800041, 0xaa1f03e2, 0xf9400d08, 0xb85fc110,
                   0x72851691, 0x72b21ff1, 0x6b11021f, 0x54000040, 0xd4304500, 0xd63f0100,
                   0x350003e0),
        0x1f4d80: (0xb9407668, 0x51000508, 0x7100011f, 0xb9007668, 0x540004ec, 0xf9400a68,
                   0xaa1303e0, 0x52800061, 0xaa1f03e2, 0xf9400d08, 0xb85fc110, 0x72851691,
                   0x72b21ff1, 0x6b11021f, 0x54000040, 0xd4304500, 0xd63f0100),
        # OF success or -EPROBE_DEFER returns immediately. Fallback compares
        # device and connection names under the same lock as lookup insertion.
        0xc5b6ec: (0xaa0003f5, 0xf9417400, 0xaa0103f3, 0xb40000e0, 0xaa1303e1, 0x97ffff89,
                   0xb13ffc1f, 0x540002c3, 0xb108141f, 0x54000280, 0x928002a0, 0xb4000255,
                   0xb4000233, 0xf9403ab4, 0xb5000054, 0xf94002b4, 0xf000a940, 0x91090000,
                   0x940de2fc, 0xf000a956, 0x9109c2d6, 0xf94002d5, 0xeb1602bf, 0x540001e1),
        0xc5b784: (0xf85f02a0, 0xaa1403e1, 0x940cbd29, 0x35ffff40, 0xf85f82a0, 0xaa1303e1,
                   0x940cbd25, 0x35fffec0, 0xf85e02a0, 0xd0ffe261, 0x9130a021, 0x97fffe50),
        0xc5c8fc: (0xaa0003f4, 0xd000a940, 0x91090000, 0xaa0103f3, 0x940dde86, 0xb40002f3,
                   0xaa1f03e8, 0x52800038, 0x52800619, 0xd000a955, 0x9109c2b5, 0x14000005),
        0xc5c93c: (0x9b195108, 0xf94006b6, 0xaa1503e2, 0xaa1603e1, 0x91008117, 0xaa1703e0,
                   0x97e9fa1b, 0x3607fea0, 0xf90006b7, 0xa9005af5, 0xf90002d7, 0x17fffff1),
        # rwmmio event class reg callback. Operations 0/2 attach the normal/perf
        # probe, 1/3 detach it. The static flag alone cannot show an active probe.
        0x211b990: (0x10,), 0x211ba20: (0x10,),
        0x1efa40: (0x3941c008, 0x36200528),
        0x1efa54: (0x7100043f, 0x2a1f03e8, 0x540000ec, 0x34000221, 0x7100043f, 0x54000341,
                   0xa9410008, 0xf9400501, 0x14000009, 0x7100083f, 0x540001a0, 0x71000c3f,
                   0x54000261, 0xa9412009, 0xaa0003e2, 0xf9400921, 0xaa0803e0, 0x97ff8694,
                   0x2a1f03e8, 0x1400000c),
        0x1efaa4: (0xa9410008, 0xf9400501, 0x14000007, 0xf9400808, 0xf9400901, 0xb4000141,
                   0xf9400c08, 0xaa0003e2, 0xaa0803e0, 0x97ff865f, 0x2a0003e8, 0x2a0803e0),
        0x1efae0: (0x12800248,), 0x1efae8: (0xd4210000,),
        # Manual tracepoint discovery, registration and release stores to funcs.
        0x1d1a94: (0x9000a0b5, 0x9134c2b5, 0xf000a088, 0x910fa108),
        0x1d1ab8: (0xaa0003f4, 0xaa1603f7, 0xb88046e8, 0xaa1303e1, 0x8b0802c0),
        0x1d1ae4: (0xd63f0280, 0xeb1502ff, 0x910012d6, 0x54fffe83),
        0x1d148c: (0x910003e1, 0xaa1503e0, 0x52800142, 0x52800023, 0xa9004ff4, 0x97fffebc),
        0x1d0fb8: (0xaa0003f4,), 0x1d1000: (0xf9402293,),
        0x1d1220: (0x91010289, 0xc89ffd38), 0x1d12f4: (0x91010288, 0xc89ffd1a, 0x91002280, 0x94035421),
        # Cell and device write branches. Only the no-keepout paths below
        # dispatch directly through the provider's reg_write callback.
        0xc5bc84: (0xf9400000, 0x94000004), 0xc5bcd0: (0x394ec288, 0x37000608),
        0xc5bf48: (0xb9442288, 0xb9400801, 0x34000168),
        0xc5bf7c: (0xf9421a88, 0xb40003a8, 0xf9422288),
        0xc5bfa4: (0xf9421a88, 0xf9422680), 0xc5bfd0: (0xd63f0100,),
        0xc5c740: (0xb9442008, 0xaa0203f3, 0x34000108),
        0xc5c768: (0xf9421808, 0xb4000428, 0xf9422008),
        0xc5c78c: (0xf9421ac8, 0xf94226c0, 0x2a1403e1, 0xaa1503e2, 0xaa1303e3),
        0xc5c7b8: (0xd63f0100,),
        0xc5ba60: (0x94000010, 0x34000120), 0xc5baf8: (0xf94216c8, 0xb4000488, 0xf94226c0),
        0xc5bb20: (0xd63f0100, 0x350009a0),
        0x8de600: (0xf9401aa8, 0xf94022a0), 0x8de620: (0xd63f0100,),
        0x8de674: (0x97fffcca,), 0x8de6dc: (0xa94382a8,), 0x8de6f8: (0xd63f0100,),
        0x8de728: (0x97fffd35,), 0x8ddc68: (0xf9401a68, 0xf9402260),
        0x8ddc90: (0xd63f0100,), 0x8dddcc: (0xa9438268,), 0x8ddde8: (0xd63f0100,),
    }.items():
        require(struct.unpack_from(f'<{len(words)}I', kernel, pc) == words, f'SDAM read path {pc:x}')
    dest.write_bytes(kernel[START:END])


def regmap(path):
    raw = path.read_bytes()
    require(len(raw) == END-START, 'regmap window')
    dis = command('objdump', '-D', '-b', 'binary', '-m', 'aarch64', '--adjust-vma='+hex(START), str(path))
    body = ' '.join(dis.split())
    # Normal formatted register path. Cache hits and custom update callbacks are separate branches.
    check_sequence(body, '8d9a74:', 'ldr x8, [x19, #56]', 'ldr x9, [x19, #8]',
                   'adrp x11, 0x8da000', 'add x11, x11, #0x4a4', 'str x11, [x20, #472]',
                   'stp x10, x8, [x20, #488]', '8da4a4:', 'bl 0x8dde88', 'cbnz w0, 0x8da518',
                   'blr x8', 'mov w0, wzr', 'str w8, [x19]', '8da518:', 'ret',
                   '8dcb24:', '8dcc08:', 'bl 0x8dd99c', 'mov w25, w0', 'cbnz w0, 0x8dcc5c',
                   'bl 0x8db438', '8dcc5c:', 'mov w0, w25', 'ret',
                   '8dd8ec:', 'bl 0x8dd99c', 'mov w19, w0', 'mov w0, w19', 'ret',
                   '8dd99c:', 'bl 0x8dfd50', 'cbz w0, 0x8dda28', 'ldr x8, [x20, #472]',
                   '8dda28:', 'ret', '8ddb2c:', 'blr x8', 'cbnz w0, 0x8dda28',
                   'bl 0x8dfe60', '8dde88:', 'ldr x8, [x19, #496]', '8de03c:', 'blr x8',
                   '8de078:', 'ret')
    # Pin the return tails as well as the branch targets. Reject edits that clobber w0.
    for start, end in [(0x8de040, 0x8de078), (0x8da518, 0x8da528), (0x8dda28, 0x8dda3c)]:
        tail = body.split(f'{start:x}: ', 1)[1].split(f'{end:x}: ', 1)[0]
        require(not re.search(r'\b[wx]0\b|\bbl[r]?\b', tail), 'regmap return changed')
    sync_trace(body)
    write_trace(body)
    mapping_trace(path.parent)
    return dict(lookup=dict(setter_callers=[0xadef8c, 0xae2c64, 0xae3318], cooling_mutex=976,
                            platform_remove=0x8b24b8, cooling_release=0xadb4d8, quiescence_verified=False,
                            managed_release=0xc5b918, match=0xc5b9a0, provider_count_offset=932,
                            release_observed=False, remove=0xc5c998, link_offset=32, handle_revocation_verified=False,
                            head=0x2186270, stride=48, defer_errno=-517, runtime_excluded=False),
                mmio=dict(counter_repair_verified=False, file_masks=[2, 4], acquire=0x1eed00, registration_sites=[0x1eed7c, 0x1eed98, 0x1eedb4],
                          scheduler_counts=[0x2234d08, 0x2234d0c],
                          scheduler_hooks=['sched_switch', 'sched_wakeup_new', 'sched_wakeup'],
                          attach_errors=[0x1eff0c, 0x1f4c3c], rollback_verified=False,
                          callers=[0x1efe38, 0x1efee8, 0x1f4bbc, 0x1f4dc0], reg_callback=0x1efa40, probes=[0x6d8374, 0x6d844c],
                          registration_verified=False, event_class=0x21aeb08, raw_args=5, callback_offset=64, callback_stride=24, live_hooks_excluded=False),
                fallback=fallback_trace(body), shared_value_offset=2, drop_end_inclusive_delta=1, bypass_skips_drop=True,
                iio_map_direct_sites_first_16_mib=[0xc25a9c], runtime_iio_mapping_verified=False,
                window_sha256=hashlib.sha256(raw).hexdigest(), exports={k:v[1] for k,v in EXPORTS.items()},
                nonzero_skips_parse=True, nonzero_stops_read_modify_write=True, zero_count_detected=False)


def reset_trace(code):
    work = function_body(code, 'wcd_usbss_check_surge_work_fn')
    thread = function_body(code, 'wcd_usbss_surge_kthread_fn')
    call = 'CALL26 .text.unlikely.+0x374 '
    check_sequence(work, '<wcd_usbss_is_in_reset_state>', 'tbnz w0, #0, 3d30 ', '3d30:', call)
    check_sequence(thread, '4724:', call, '<wcd_usbss_is_in_reset_state>', 'tbz w8, #0, 4738 ',
                   'cbz x8, 4724 ', 'CALL26 cancel_delayed_work_sync', 'b 4724 ')
    reset = function_body(code, 'wcd_usbss_reset_routine')
    check_sequence(reset, '374:', 'CALL26 regcache_mark_dirty', 'CALL26 regcache_sync 3bc:',
                   'mov w1, #0xa1 ', 'CALL26 regmap_update_bits_base 3e0:', 'mov w1, #0x419 ',
                   'mov w3, wzr', 'CALL26 regmap_update_bits_base 404:', 'mov w1, #0x419 ',
                   'mov w3, #0x8 ', 'CALL26 regmap_update_bits_base 428:', 'mov w10, #0xb8 ',
                   'tst w9, w10', 'b.eq 44c ', 'mov w1, #0x3 ', 'CALL26 blocking_notifier_call_chain')
    require(re.findall(r'\b[wx]0\b', reset.split('CALL26 regcache_sync')[1].split('428:')[0]) == ['x0']*3,
            'review reset result handling')
    refs = re.findall(r'^\s*([0-9a-f]+):\s+[0-9a-f]+\s+\w+\s+[^\n]*#37[67]\]', code, re.M)
    require(refs == ['524','538','568','56c','58c'], 'review direct page byte references')
    check_sequence(function_body(code, 'regmap_bus_gather_write'), '<wcd_usbss_page_write>',
                   'mov w21, w0', 'cbnz w0, 190 ', '<wcd_usbss_i2c_write_device>', 'mov w21, w0',
                   'tbnz w0, #31, 210 ', '190:', 'CALL26 mutex_unlock', 'mov w0, w21', 'ret',
                   '210:', 'CALL26 _dev_err', 'b 190 ')
    check_sequence(function_body(code, 'regmap_bus_write'), '<regmap_bus_gather_write>', 'ret')
    check_sequence(function_body(code, 'regmap_bus_gather_write'), 'mov x21, x1',
                   'ldrh w24, [x21]', 'add x1, sp, #0x4', 'strh w24, [sp, #4]',
                   '<wcd_usbss_page_write>', 'ldrh w1, [sp, #4]', '<wcd_usbss_i2c_write_device>')
    return dict(surge_callers=2, direct_page_byte_sites=[int(x,16) for x in refs],
                explicit_page_invalidation_seen=False, sync_and_update_status_checked=False,
                page_after_reset_verified=False)


def replay_read(cached_page, register, select, read):
    """First uncached data read with unknown hardware page after a hypothetical reset."""
    require(cached_page is None or type(cached_page) is int and 0 <= cached_page <= 4, 'page')
    require(type(register) is int and 0 < register < 0x4ec, 'register')
    skip = cached_page == register >> 8
    require(skip == (len(select) == 0), 'page selection mismatch')
    page = None if skip else transfer_result('write', select)
    status = 0 if skip else page['callback_status']
    require((status != 0) == (len(read) == 0), 'unexpected read')
    result = None if status else transfer_result('read', read)
    if result:
        status = result['callback_status']
    return dict(status=status, parsed=status == 0, select_skipped=skip,
                both_complete=bool(page and page['complete'] and result and result['complete']),
                physical_open_verified=False, release_allowed=False)


def audit(folder, code):
    return dict(kernel=regmap(folder / 'protection/regmap.bin'), reset=reset_trace(code))


def write_trace(body):
    # Regmap's ordinary formatted path, including the scratch slot shared with the read parser.
    check_sequence(body, '8da100:', 'str x0, [x20, #88]', 'ldr x8, [x20, #136]', 'cbz x8, 0x8da194',
                   '8da194:', 'ldr x8, [x20, #152]', 'strb w8, [x20, #512]',
                   'add x8, x8, #0xafc', 'str x8, [x20, #480]',
                   '8da4a4:', 'ldp x9, x21, [x0, #104]', 'ldr x8, [x0, #88]',
                   'add x22, x8, x9', 'add x2, x22, x21', 'bl 0x8dde88', 'add x0, x22, x21',
                   '8da698:', 'lsl w8, w1, w2', 'strb w8, [x0]', '8da77c:', 'ldrb w0, [x0]',
                   '8daafc:', 'ldp x10, x11, [x20, #104]', 'ldr x9, [x20, #88]',
                   'add x9, x9, x10', 'add x0, x9, x11', 'blr x8', 'ldr x8, [x20, #88]',
                   'add x8, x8, x9', 'add x2, x8, x10', 'bl 0x8db90c')
    check_sequence(body, '8db90c:', 'mov x21, x2', 'ldp x27, x9, [x0, #104]', 'ldr x26, [x0, #88]',
                   'ldrb w8, [x19, #581]', 'tbnz w8, #0, 0x8dbc78', 'ldr x8, [x19, #160]',
                   'bl 0x8dfe60', 'cbnz w0, 0x8dc278', 'ldrb w8, [x19, #580]',
                   '8dbd60:', 'add x10, x26, x27', 'lsr w23, w8, w9',
                   'add x22, x10, x9', 'stur w23, [x29, #-12]', '8dbf04:', 'cmp x21, x22',
                   'b.eq 0x8dbf58', '8dbf58:', 'ldr x8, [x19, #504]', 'ldr x1, [x19, #88]',
                   'blr x8', 'cbz w0, 0x8dc06c', 'cmn w0, #0x20c ', 'b.ne 0x8dc01c',
                   '8dc004:', 'blr x8', 'mov w21, w0', '8dc014:', 'mov w0, w21', 'b 0x8dc06c',
                   '8dc01c:', 'ldrb w8, [x19, #581]', 'tbnz w8, #0, 0x8dc06c',
                   'ldr x8, [x19, #160]', 'cbz x8, 0x8dc06c', 'ldr x8, [x19, #552]',
                   'cbz x8, 0x8dc06c', 'ldr x8, [x8, #64]', 'cbz x8, 0x8dc06c',
                   'ldur w1, [x29, #-12]', 'mov w21, w0', 'add w2, w1, #0x1 ',
                   'blr x8', 'b 0x8dc014')
    check_sequence(body, '8e129c:', 'lsr x9, x9, x8', 'tbz w9, #0, 0x8e12c4', '8e12c4:',
                   'mov w0, #0xfffffffe ', '8e18d8:', 'mov w19, w2', 'mov w21, w1',
                   '8e191c:', 'sub w2, w9, w1', 'bl 0x6b4324', '8e193c:', 'subs w8, w19, w12',
                   'b.cc 0x8e1904', 'ldr w10, [x20, #540]', '8e1984:', 'udiv w8, w8, w10',
                   'add w9, w8, #0x1 ', 'b 0x8e191c')


def mapping_trace(folder):
    def dump(name, address):
        dis = command('objdump', '-D', '-b', 'binary', '-m', 'aarch64',
                      '--adjust-vma='+hex(address), str(folder / name))
        return ' '.join(dis.split())

    check_sequence(dump('bitmap.bin', 0x6b4324), 'lsr w10, w1, #6', 'lsl x11, x9, x1',
                   'bic x11, x13, x11', 'str x11, [x8], #8')
    check_sequence(dump('mapping.bin', 0xc25800), 'c25848:', 'adrp x20, 0x217f000',
                   'add x20, x20, #0x600', 'c25a70:', 'bl 0xc25848',
                   'c25c24:', 'bl 0xc25ccc', 'cmn x0, #0x13 ', 'b.ne 0xc25cb8',
                   'adrp x21, 0x15aa000', 'add x21, x21, #0x7ea', 'bl 0x8b6fdc',
                   'tbz w0, #0, 0xc25ca0', 'bl 0xc25ccc', 'c25ccc:', 'adrp x1, 0x14c3000',
                   'add x1, x1, #0x3db', 'bl 0x8b7c14', 'cmn x0, #0x205 ', 'b.eq 0xc25da0',
                   'c25ddc:', 'bl 0xc25c24', 'cmn x0, #0x13 ', 'b.ne 0xc25f38',
                   'adrp x22, 0x217f000', 'add x22, x22, #0x600',
                   'ldr x1, [x8, #8]', 'bl 0xf8ac30', 'cbnz w0, 0xc25e50',
                   'ldr x1, [x8, #16]', 'bl 0xf8ac30', 'cbnz w0, 0xc25e50',
                   'ldr x19, [x9]', 'ldr x1, [x22, #136]', 'bl 0xf8ac30')


def fallback_trace(body):
    # -ENOTSUPP takes a second, contiguous write. Its result jumps past the drop callback.
    check_sequence(body, '8dbf4c:', 'blr x8', 'cbnz w0, 0x8dbf90', '8dbf88:', 'blr x8',
                   'cbz w0, 0x8dc06c', '8dbf90:', 'cmn w0, #0x20c ', 'b.ne 0x8dc01c',
                   '8dbf98:', 'ldp x8, x24, [x19, #104]', 'add x25, x8, x20',
                   'add x0, x25, x24', 'bl 0x2ece34', 'cbz x0, 0x8dc1f4',
                   'ldr x1, [x19, #88]', 'mov x23, x0', 'bl 0xf8a820',
                   'ldr x8, [x19, #112]', 'mov x1, x21', 'mov x2, x20',
                   'add x0, x23, x8', 'bl 0xf8a820', 'ldr x8, [x19, #504]',
                   'mov x1, x23', 'blr x8', 'mov w21, w0', 'mov x0, x23', 'bl 0x2ed2c8',
                   'mov w0, w21', 'b 0x8dc06c', '8dc01c:', 'ldr x8, [x8, #64]',
                   '8dc06c:', '8dc1f4:', 'mov w0, #0xfffffff4 ', 'b 0x8dc230')
    # Existing tree node: a missing validity bit is a miss even if the data byte remains.
    check_sequence(body, '8e095c:', 'ldr x9, [x23, #160]', 'blr x9', 'cmp w22, w19',
                   'b.eq 0x8e0a04', 'ldr x9, [x23, #152]', '8e0a00:', 'blr x9',
                   '8e11e0:', 'tbz w9, #0, 0x8e12c4', 'bl 0x8e0ac4', 'str w8, [x19]',
                   '8e12c4:', 'mov w0, #0xfffffffe ', '8e12dc:', '8e1394:',
                   'b.eq 0x8e13e4', 'udiv w2, w10, w8', 'ldr x10, [x9, #8]', 'lsl x8, x8, x2',
                   'b 0x8e17b4', 'stset x8, [x10]', '8e13cc:', 'bl 0x8e095c', 'mov w0, wzr',
                   'cbz x0, 0x8e1760', '8e1760:', 'mov w0, #0xfffffff4 ', '8e17b4:',
                   'ldxr x11, [x10]', 'orr x11, x11, x8', 'stxr w12, x11, [x10]',
                   'cbnz w12, 0x8e17bc', 'b 0x8e13cc')
    return dict(trigger=-524, allocation_failure=-12, fallback_error_skips_drop=True,
                refill_sets_valid_bit=True, unchanged_byte_can_revalidate=True,
                fallback_seen_on_hardware=False)
