"""Local PJD110 adapter for the offline diagnostic contract. No Binder or device access."""
import json
import re
from pathlib import Path
import sys

if __package__:
    from .registration import replay_event31
    from .link import Link, Reply
    from .usb_service import UsbEvidence, UsbService
else:
    from registration import replay_event31
    from link import Link, Reply
    from usb_service import UsbEvidence, UsbService


class WaffleHal:
    def __init__(self, product, trees, observe):
        expected = dict(device='waffle', model='PJD110', product='OP5929L1',
                        vendor_device='OP595DL1', soc='SM8650', abi='arm64-v8a')
        if any(product.get(k) != v for k, v in expected.items()):
            raise ValueError('unsupported product')
        topology = trees['topology']
        bus = topology['switch_bus']
        if (bus['dma_provider'] != '/soc/qcom,gpi-dma@a00000' or bus['address'] != 14 or
                bus['controller'] != '/soc/qcom,qupv3_1_geni_se@ac0000/i2c@a8c000' or
                observe['adc']['spmi']['channel'] != 0x717):
            raise ValueError('wrong peripheral binding')
        effects = observe['effects']
        message = effects['charging']['message']
        tracking = message['tracking']
        cancel = message['cancellation']
        event = effects['bus']['gpi']['event31']
        schedule = event['scheduling']
        if (bus['channel_flags'] != [0, 0] or schedule['mode_offset'] != 800
                or schedule['channel_offsets'] != [280, 672] or schedule['controller_state_offset'] != 944
                or schedule['channel_stop_state'] != 4 or schedule['dispatch_min_state'] != 2
                or schedule['direct_when_zero'] is not True or schedule['post_reset_delivery_verified'] is not False):
            raise ValueError('unreviewed GPI scheduling')
        masks = schedule['reset_masks']
        if ((masks['config_state'], masks['allocated_state']) != (2, 3)
                or (masks['initial_shadow'], masks['mask_bits'], masks['event_bit']) != (79, 7, 3)):
            raise ValueError('unreviewed reset mask')
        self._channel_flags = tuple(bus['channel_flags'])
        tasklet = effects['thermal']['mask']['tasklet']
        teardown = message['teardown']
        scope = effects['ramdisks']
        wired = observe['wired']
        if ((wired['usb_property'], wired['property_name'], wired['limit_property']) != (17, 'CURRENT_NOW', 38)
                or wired['scales_negative_return'] is not True or wired['power_supply_multiplier'] != 1000
                or wired['input_current_now_binding_verified'] is not False):
            raise ValueError('unreviewed current property')
        stop = effects['bus']['gpi']['stop']
        mmio = observe['recovery']['kernel']['mmio']
        if ((mmio['callback_offset'], mmio['callback_stride']) != (64, 24)
                or (mmio['event_class'], mmio['raw_args']) != (0x21aeb08, 5)
                or mmio['probes'] != [0x6d8374, 0x6d844c] or mmio['reg_callback'] != 0x1efa40
                or mmio['registration_verified'] is not False
                or mmio['live_hooks_excluded'] is not False):
            raise ValueError('unreviewed MMIO trace dispatch')
        if mmio['callers'] != [0x1efe38, 0x1efee8, 0x1f4bbc, 0x1f4dc0]:
            raise ValueError('unreviewed trace callers')
        if mmio['attach_errors'] != [0x1eff0c, 0x1f4c3c] or mmio['rollback_verified'] is not False:
            raise ValueError('unreviewed trace rollback')
        if (mmio['scheduler_counts'] != [0x2234d08, 0x2234d0c] or
                mmio['scheduler_hooks'] != ['sched_switch', 'sched_wakeup_new', 'sched_wakeup']):
            raise ValueError('unreviewed scheduler cleanup')
        if mmio['acquire'] != 0x1eed00 or mmio['registration_sites'] != [0x1eed7c, 0x1eed98, 0x1eedb4]:
            raise ValueError('unreviewed scheduler acquisition')
        if mmio['file_masks'] != [2, 4] or mmio['counter_repair_verified'] is not False:
            raise ValueError('unreviewed scheduler file state')
        self._scheduler_hooks = tuple(mmio['scheduler_hooks'])
        self._trace_errors = tuple(mmio['attach_errors'])
        self._trace_callers = tuple(mmio['callers'])
        lookup = observe['recovery']['kernel']['lookup']
        if ((lookup['head'], lookup['stride'], lookup['defer_errno']) != (0x2186270, 48, -517)
                or (lookup['remove'], lookup['link_offset']) != (0xc5c998, 32)
                or (lookup['managed_release'], lookup['match'], lookup['provider_count_offset']) !=
                (0xc5b918, 0xc5b9a0, 932) or lookup['release_observed'] is not False
                or lookup['handle_revocation_verified'] is not False
                or (lookup['platform_remove'], lookup['cooling_release']) != (0x8b24b8, 0xadb4d8)
                or lookup['setter_callers'] != [0xadef8c, 0xae2c64, 0xae3318] or lookup['cooling_mutex'] != 976
                or lookup['quiescence_verified'] is not False
                or lookup['runtime_excluded'] is not False):
            raise ValueError('unreviewed dynamic NVMEM lookup')
        self._trace_probes = tuple(mmio['probes'])
        sites = observe['protection']['device_write_sites']
        if (any(type(n) is not int for n in sites.values()) or sites != dict(
                qpnp_tri_led_set=3, amoled_ecm_enable=15, amoled_ecm_disable=1, sdam_full_irq_handler=3,
                haptics_boost_vreg_enable=2, lra_calibration_store=1, qpnp_lpg_pwm_set_output_type=7,
                qpnp_lpg_pwm_src_enable=5, qpnp_lpg_sdam_hw_init=2, qpnp_lpg_set_lut_pattern=1)):
            raise ValueError('unreviewed NVMEM device write sites')
        inventory = observe['protection']['feedback']['inventory']
        calls = inventory['imported_calls']
        if (any(type(n) is not int or n <= 0 for drivers in calls.values() for n in drivers.values())
                or {symbol: sum(drivers.values()) for symbol, drivers in calls.items()} !=
                dict(nvmem_cell_write=5, nvmem_device_write=40, tracepoint_probe_register=57,
                     tracepoint_probe_register_prio=4)
                or calls['nvmem_cell_write'].get('oplus_chg_v2') != 1
                or any('qti_ocp_notifier' in drivers for drivers in calls.values())):
            raise ValueError('unreviewed tracepoint or storage references')
        events = inventory['trace_events']
        expected = dict(calls['tracepoint_probe_register'])
        for driver, count in calls['tracepoint_probe_register_prio'].items():
            expected[driver] = expected.get(driver, 0)+count
        if ({name: len(labels) for name, labels in events.items()} != expected
                or any(not isinstance(label, str) or not label or 'rwmmio' in label.lower()
                       for labels in events.values() for label in labels)
                or len({label for labels in events.values() for label in labels}) != 46):
            raise ValueError('unreviewed tracepoint events')
        writers = observe['protection']['cell_writers']
        if (writers['reboot'] != 'restart_reason' or writers['gpu'] != 'wr_thermal_flag'
                or (writers['gpu_remove'], writers['gpu_set']) != (0x16c, 0x1d0)
                or writers['live_write_verified'] is not False
                or any(calls['nvmem_cell_write'].get(name) != 1
                       for name in ('gpu_dump_skip_cdev', 'qcom_reboot_reason'))):
            raise ValueError('unreviewed NVMEM writers')
        reset = stop['reset']
        if ((reset['opcode'], reset['offset'], reset['stride']) != (9, 0x23008, 0x4000)
                or reset['indirect_mask_verified'] is not False):
            raise ValueError('unreviewed GPI reset command')
        if ((stop['command'], stop['expected_state'], stop['timeout_ticks']) != (2, 3, 63)
                or stop['completion_offset'] != 1016 or stop['channel_states'] != [296, 688]
                or stop['event31_state_gate'] is not False or stop['cursor_offset'] != 48
                or stop['callback_before_advance'] is not True
                or stop['reset_error_skips_mark_and_free'] is not True
                or stop['error_can_continue'] is not True or stop['restart_can_hide_stop_error'] is not True):
            raise ValueError('unreviewed stop command')
        if topology['protection']['shared_ocp_log'] != '/soc/qcom,spmi@c42d000/qcom,pmk8550@0/sdam@7000/ocp-log@76':
            raise ValueError('unreviewed protection log')
        parent = observe['protection']['pmic']
        self._pmic_hash = observe['protection']['module_sha256']['qcom_spmi_pmic.ko']
        if (topology['protection']['pmk_can_sleep_property'] is not False
                or parent['compatible'] != 'qcom,spmi-pmic' or parent['extended_bus'] is not True
                or (parent['absent_config'], parent['present_config']) != (0x1980, 0x1838)
                or parent['static_lock'] != 'spin_lock_irqsave'
                or parent['live_binding_verified'] is not False):
            raise ValueError('unreviewed PMK8550 parent')
        pps = observe['protection']['pps']
        if (topology['protection']['pps_input_node_present'] is not False
                or pps['rmos_offsets'] != [2936, 3644] or pps['functions'] != [310, 307, 1007]
                or pps['input_callback'] != 0x9f090 or pps['direct_consumer_verified'] is not False
                or (pps['battery_selectors'], pps['property_calls']) != (8, 45)
                or pps['dynamic_rmos_verified'] is not False
                or pps['shunt_calibration_verified'] is not False):
            raise ValueError('unreviewed PPS impedance')
        remote = pps['remote']
        soccp = topology['virtual_buck']['soccp_support']
        if (type(soccp) is not bool or remote['setter'] != 1001 or remote['completion_offset'] != 488
                or remote['soccp'] != [0x300, 29, 30] or remote['standard'] != [0x33, 34, 35]
                or remote['switch_args'] != [5500, 800, 1000] or remote['verify_id'] != 1010
                or remote['cache_offsets'] != [2904, 2900]
                or remote['application_verified'] is not False):
            raise ValueError('unreviewed PPS remote route')
        verify = remote['verification']
        if (verify['standard'] != [0x32, 42, 656, 168] or verify['soccp'] != [0x301, 37, 256, 148]
                or verify['timeout_errno'] != -110 or verify['cache_invalidation_verified'] is not False
                or verify['timeout_ticks'] != 625 or verify['generation_verified'] is not False
                or verify['selector_reread'] is not True or verify['freshness_verified'] is not False):
            raise ValueError('unreviewed adapter verification')
        link = verify['link']
        if ((link['state_offset'], link['up_work'], link['up_opcode'], link['down_return']) != (776, 792, 4, 0)
                or type(link['down_return']) is not int or link['retention_verified'] is not False
                or (link['reply_target'], link['completion_offset']) != (0x1bd584, 488)
                or link['direct_cache_store'] is not False
                or link['refresh_verified'] is not False):
            raise ValueError('unreviewed GLINK reconnect')
        dispatch = observe['protection']['dispatch']
        if ((dispatch['workqueue'], dispatch['client_lock'], dispatch['registry']) != (280, 64, 40)
                or (dispatch['unlock'], dispatch['invoke']) != (0xb70, 0xbcc)
                or (dispatch['client_slot'], dispatch['state_callback']) != (432, 104)
                or (dispatch['queue_lock'], dispatch['queue_head'], dispatch['offline_register_errno']) !=
                (176, 288, -517) or dispatch['reuse_drain_verified'] is not False
                or dispatch['remove_wait_verified'] is not False
                or dispatch['platform_flush'] is not True or dispatch['disconnect_drain_verified'] is not False
                or dispatch['client_lifetime_verified'] is not False):
            raise ValueError('unreviewed GLINK dispatch')
        ibus = observe['protection']['ibus']
        if (ibus['slave_tables'] != [0x17e58, 0x19330] or ibus['slots'] != [56, 120]
                or (ibus['threshold_offset'], ibus['consecutive']) != (2244, 3)
                or ibus['bcc_current'] != dict(owner=0x800a, opcode=0x10003, field='batt_current',
                                               payload_offset=32, length_offset=524, input_verified=False)
                or ibus['bcc_current']['input_verified'] is not False
                or ibus['adsp_probe'] != 0x2028e0 or ibus['slave_matches'] != ['slave_vphy_sc8547', 'oplus,sc8547d']
                or ibus['selected_verified'] is not False or ibus['units_verified'] is not False):
            raise ValueError('unreviewed IBUS monitoring')
        self._soccp = soccp
        self._pps_route = tuple(remote['soccp' if soccp else 'standard'])
        self._notifier_hash = observe['protection']['module_sha256']['qti_ocp_notifier.ko']
        provider = observe['protection']['sdam']
        if (provider['binding'] != 'qcom,spmi-sdam' or provider['read_offset'] != 0x19c
                or provider['write_offset'] != 0x278 or provider['ocp_writer_verified'] is not False
                or provider['bulk_sites'] != 1 or provider['regmap_lock_slots'] != [48, 56]
                or provider['ext_read_limits'] != [16, 8] or provider['long_read_opcode'] != 0x38
                or provider['runtime_segmentation_verified'] is not False
                or provider['effective_lock_verified'] is not False
                or provider['cross_read_snapshot_verified'] is not False):
            raise ValueError('unreviewed OCP provider')
        release = event['release']
        if (release['clear_masks'] != [127, 1, 3, 1, 15, 15, 1] or
                release['disable_previous_state'] != 3 or release['ring_free_before_disable'] is not True):
            raise ValueError('unreviewed event ring release')
        if (event['irq_schedule_bit'] != 3 or event['tasklet_state_offset'] != 0x3d8 or
                event['release_tasklet_offset'] != 0x3d0 or event['terminate_kills_tasklet'] is not False or
                event['channels'] != ['tx', 'rx'] or event['callback'] != 'gi2c_ev_cb' or
                event['completion_offset'] != effects['bus']['shared_completion'] or
                event['current_message_offset'] != 1312 or event['nack_uses_current_message'] is not True or
                event['event_class'] != 0 or event['config_slot'] != 304):
            raise ValueError('unreviewed GPI registration')
        if (tasklet['callback'] != 0x13e434 or tasklet['handler_offset'] != 112 or
                tasklet['clear_before_lookup'] is not True):
            raise ValueError('unreviewed resend tasklet')
        if (set(scope['images']) != {'init_boot', 'vendor_boot', 'recovery'} or
                any(item['direct_olc_literals'] != [] for item in scope['images'].values())):
            raise ValueError('unreviewed ramdisk scope')
        if topology['protection']['irq_specifiers'] != [[0, 144, 1, 1], [0, 145, 1, 1]]:
            raise ValueError('unexpected ADC interrupt routing')
        if ((teardown['wait_mutex'], teardown['processing_mutex']) != (48, 96) or
                teardown['queue_before_stop'] is not True or teardown['wait_flag_offset'] != 40 or teardown['inner_stop_check'] is not False or
                teardown['wait_error_unlock'] is not True):
            raise ValueError('unreviewed tracking thread')
        attr = message['attribute']
        descriptor = attr['descriptor']
        if (descriptor['visibility_callback'] != 0xad83ac or descriptor['always_visible_id'] != 64 or
                descriptor['runtime_access_verified'] is not False or descriptor['property_ids'] != [4, 12, 8, 17, 16, 38, 65, 52] or
                descriptor['writable_id'] != 38 or descriptor['helper_unwind_refs'] != 2):
            raise ValueError('unreviewed power supply descriptor')
        named = observe['cache']['named_adc']
        if (attr['proc_candidates'] != ['charger_factorymode_test', 'integrate_gauge_fcc_flag', 'hmac',
                                       'reserve_soc_debug', 'dec_cv_cc']
                or attr['dynamic_usb_add'] is not True or attr['usb_get_property'] != 0x2bec
                or attr['dynamic_table_provider_verified'] is not False
                or named['oplus_usb_node_delete'] != ['oplus_chg_v2']
                or named['oplus_usb_node_add'] != ['oplus_chg_v2'] or named['input_current_now'] != []):
            raise ValueError('unreviewed current node provider')
        self._readable = frozenset(descriptor['property_ids']) | {descriptor['always_visible_id']}
        self._writable = descriptor['writable_id']
        wired_files = attr['wired_files']
        if (wired_files != ['otg_online', 'otg_switch', 'usb_status', 'typec_cc_orientation',
                            'fast_chg_type', 'usbtemp_volt_l', 'usbtemp_volt_r', 'reverse_chg_type', 'power_role']
                or cancel['retry_after_unlock'] is not True or cancel['counter_write_after_complete'] is not True):
            raise ValueError('unreviewed wired registration or upload lifetime')
        if ((cancel['timeout_ticks'], cancel['retry_ticks'], cancel['cancel_test_bit']) != (750, 125, 0) or
                cancel['reset_after_processing_unlock'] is not True):
            raise ValueError('unreviewed upload timeout')
        if (cancel['timeout_target'] != 0x850 or message['queued_work_offset'] != 0x11008 or
                message['attribute']['declared_mode'] != '0644'):
            raise ValueError('unreviewed reporting path')
        if topology['olc']['property_present'] is not False or tracking['no_property_slot6'] != 0:
            raise ValueError('unreviewed exception configuration')
        # Keep vendor-specific reasons behind the adapter. The common service
        # sees the same interface even if another device uses no GPI or MMS.
        self._checks = {
            'reset_irq_mask_verified': masks['reset_mask_verified'],
            'residual_events_excluded': stop['residual_events_excluded'],
            'stop_timeout_recovered': stop['timeout_recovery_verified'],
            'stop_generation': stop['generation_verified'],
            'ring_irq_masked_before_free': release['prior_mask_verified'],
            'upload_retry_idle': cancel['retry_quiescence_verified'],
            'irq_reschedule_excluded': event['irq_reschedule_excluded'],
            'event_generation': event['generation_verified'],
            'resend_tasklet_idle': tasklet['empty_after_teardown_verified'],
            'subscribers_idle': teardown['subscriber_drain_verified'],
            'tracking_thread_stopped': teardown['track_thread_stopped'],
            'abnormal_work_drained': cancel['abnormal_work_drained'],
            'normal_boot_policy_complete': scope['normal_boot_policy_complete'],
        }
        self._evidence = UsbEvidence(
            callbacks_drained=effects['bus']['gpi']['all_callbacks_drained'] is True and
                              effects['bus']['concurrent']['callback_drain_verified'] is True,
            interrupt_clean=effects['thermal']['mask']['pending']['residual_excluded'],
            worker_owner_verified=tracking['same_task_verified'],
            late_events_excluded=(effects['bus']['gpi']['publication']['late_publication_excluded'] is True
                                  and self._checks['event_generation'] is True
                                  and self._checks['irq_reschedule_excluded'] is True
                                  and self._checks['ring_irq_masked_before_free'] is True
                                  and self._checks['stop_generation'] is True
                                  and self._checks['reset_irq_mask_verified'] is True
                                  and self._checks['residual_events_excluded'] is True
                                  and self._checks['stop_timeout_recovered'] is True),
            irq_replay_excluded=(effects['thermal']['mask']['replay']['replay_excluded'] is True
                                 and self._checks['resend_tasklet_idle'] is True),
            reporting_work_drained=all(self._checks[k] is True for k in (
                'subscribers_idle', 'tracking_thread_stopped', 'abnormal_work_drained', 'upload_retry_idle')),
            reporting_access_verified=(message['attribute']['effective_access_verified'] is True
                                       and self._checks['normal_boot_policy_complete'] is True),
            independent_measurement=observe['adc']['independent_measurement_verified'],
            shunt_verified=observe['adc']['spmi']['physical_shunt_verified'],
            protection_verified=observe['protection']['independent_input_protection_verified'],
            routing_verified=topology['usb2']['dp_dm_routing_verified'],
            storage_isolated=False)

    def review_odm(self, evidence):
        # A requested chown is not a live access check or a measured current.
        rule = evidence['olc']
        if (evidence['partition'] != 'odm' or
                evidence['init_path'] != '/odm/etc/init/vendor.oplus.hardware.charger-V10-service.rc' or
                rule['attribute'] != '/sys/class/oplus_chg/common/chg_olc_config' or
                rule['trigger'] != 'sys.boot_completed=1' or
                (rule['requested_owner'], rule['requested_group']) != ('system', 'system') or
                rule['chmod_in_fragment'] is not False or evidence['complete_policy'] is not False):
            raise ValueError('unreviewed ODM access policy')
        if evidence['vendor_dlkm']['matching_vendor_boot_modules']['qcom_spmi_pmic.ko'] != self._pmic_hash:
            raise ValueError('PMIC driver mismatch')
        modules = evidence['vendor_dlkm']
        scans = modules['block_scan']
        if (modules['matching_vendor_boot_modules']['qti_ocp_notifier.ko'] != self._notifier_hash
                or scans['vendor_dlkm']['ocp_name_blocks'] != [0x10e1, 0x29bc]
                or scans['system_dlkm']['ocp_name_blocks'] != []
                or scans['vendor_dlkm']['trace_registration_blocks'] != 43
                or scans['system_dlkm']['trace_registration_blocks'] != 0):
            raise ValueError('unreviewed OCP or tracepoint consumers')
        monitor = modules['pmic_monitor']
        if (monitor['name'] != 'oplus_bsp_dfr_pmic_monitor' or
                monitor['conditional_regmap_update'] is not True or
                (monitor['register_offset'], monitor['mask'], monitor['value']) != (0xe5, 255, 1) or
                (monitor['low_mask'], monitor['high_shift']) != (7, 4) or
                monitor['coherent_snapshot_verified'] is not False or
                monitor['state_stride'] != 4 or monitor['field_store_offsets'] != [0, 2] or
                monitor['cached_state_pointer'] is not True or monitor['atomic_publication_verified'] is not False or
                monitor['entry_bytes'] != 2 or monitor['reread_per_entry'] is not True or
                monitor['empty_count_reaches_device_check'] is not True or
                (monitor['missing_device_errno'], monitor['short_entry_errno']) != (-517, -22) or
                monitor['independent_protection_verified'] is not False):
            raise ValueError('unreviewed PMIC monitor')
        service = evidence['service']
        policy = service['merged_policy']
        selection = policy['selection']
        loader = selection['loader']
        if (loader['reader'] != 'ReadFdToString' or loader['load'] != 'security_load_policy'
                or loader['conditional_setenforce'] is not True or loader['kernel_acceptance_verified'] is not False
                or (loader['read_error_log'], loader['load_error_log'], loader['log_severity']) !=
                (0x127ef8, 0x128090, 6) or loader['failure_exit_verified'] is not False
                or loader['enforcement_verified'] is not False):
            raise ValueError('unreviewed SELinux loading')
        dispatch = loader['post_load_dispatch']
        tables = dispatch['inline_tables']
        socket = tables['socket']
        if ((socket['requested_bytes'], socket['groups'], socket['protocol']) != (1 << 24, 0xffffffff, 15)
                or socket['passcred_checked'] is not False or socket['effective_size_verified'] is not False):
            raise ValueError('unreviewed event socket')
        sender = tables['sender']
        if ((sender['control_min'], sender['control_type'], sender['port'], sender['reject_errno']) != (16, 2, 0, 5)
                or type(sender['port']) is not int or sender['multicast'] is not True
                or sender['uid_filter_verified'] is not False):
            raise ValueError('unreviewed device event sender')
        if (tables['boot_stack'] != [36, 40, 48, 80] or tables['cmdline_stack'] != [52, 56, 64, 96]
                or tables['receive_limit'] != 8192 or tables['event_offsets'] != [0, 24, 48]
                or tables['device_calls'] != [0x1339c0, 0x133d24]
                or (tables['helper_invoke'], tables['nested_invoke'], tables['nested_flag_stack']) !=
                (0x13219c, 0xda9e0, 0x24)
                or tables['replacement_excluded'] is not False or tables['config_invoke'] != 0x170a14
                or (tables['config'], tables['helper'], tables['unchanged_target']) !=
                (0x2b1de8, 0x2b1718, 0x7a108)):
            raise ValueError('unreviewed init object tables')
        if (dispatch['selected_calls'] != [0x1704e8, 0x16fb70, 0x13166c, 0x131698]
                or dispatch['release_call'] != 0x12c048 or dispatch['targets_verified'] is not False):
            raise ValueError('unreviewed post-load indirect calls')
        fatal = loader['fatal']
        if (loader['pid1_handler'] != 0x1237c0 or loader['conditional_sysrq'] is not True
                or loader['restart_request'] is not True
                or loader['stage_calls'] != {'selinux_setup': [0x125a6c, 0x125a74],
                                              'second_stage': [0xe60cc, 0xe60d4]}
                or loader['post_load_direct_logging_sites'] != []
                or (loader['enforce_error_log'], loader['restorecon_error_log']) != (0x128158, 0x1280f8)
                or loader['second_stage_exec'] != 0x127b58
                or loader['default_slot'] != 0x2b5480 or loader['default_sites'] != [0x7a020, 0x133e54]
                or loader['pid_aware_sites'] != [0x8e298, 0x8e49c] or loader['later_override_excluded'] is not False
                or fatal['setter_before_once_guard'] is not True
                or loader['panic_key'] != 'androidboot.init_fatal_panic' or loader['panic_flag'] != 0x2ba074
                or fatal['sdk_threshold'] != 30 or fatal['non_rel_uses_liblog'] is not True
                or fatal['wrapper'] != 0x16d80
                or fatal['severity'] != loader['log_severity'] or fatal['active_aborter_verified'] is not False
                or fatal['dispatch'] != ['__android_log_call_aborter', 'indirect']
                or fatal['default_calls_abort'] is not True):
            raise ValueError('unreviewed fatal log handler')
        compiler = selection['compiler']
        if (compiler['path'] != '/system/bin/secilc' or compiler['zero_exit_required'] is not True or
                compiler['unlink_after_launch'] is not True or compiler['successful_load_verified'] is not False):
            raise ValueError('unreviewed policy compiler')
        if (selection['read_order'] != ['odm', 'vendor'] or selection['digest_pairs'] != 3
                or selection['skip_both_unreadable'] is not True or selection['open_failure_fallback'] is not True
                or selection['loaded_verified'] is not False):
            raise ValueError('unreviewed policy selection')
        if (set(policy['matching_digest_files']) != {'system', 'system_ext', 'product'} or
                any(policy[k] is not True for k in ('transition', 'directory_search', 'file_open_read_write',
                                                    'symlink_read')) or
                policy['selected_at_boot_verified'] is not False or policy['target_context_verified'] is not False):
            raise ValueError('unreviewed merged policy')
        proc = '/proc/charger/input_current_now'
        usb = '/sys/class/power_supply/usb/input_current_now'
        oplus = '/sys/class/oplus_chg/usb/input_current_now'
        expected = {'getPsyInputCurrent': [proc], 'getUsbInputCurrentNow': [usb, oplus],
                    'queryChargeInfo': [usb, oplus], 'getChgOlcConfig': [rule['attribute']],
                    'setChgOlcConfig': [rule['attribute']]}
        if (evidence['input_path_literals'] != [proc, oplus, usb] or
                {k: v['paths'] for k, v in service['methods'].items()} != expected or
                service['credentials'] != ['system', 'system'] or
                service['selinux']['domain'] != 'hal_oplus_charger_aidl' or
                service['selinux']['effective_access_verified'] is not False or
                evidence['input_provider_verified'] is not False or
                any(service[k] is not False for k in ('units_verified', 'freshness_verified',
                                                       'independent_feedback_verified'))):
            raise ValueError('unreviewed charger service')
        return dict(monitor_read_only=False, mapping_files_matched=True, owner_change_requested=True, current_readers=sorted(k for k in expected if 'Olc' not in k), effective_access_verified=False,
                    input_candidates=len(evidence['input_path_literals']), measured_current_ua=None)

    @staticmethod
    def replay_current(method, attempts):
        """Replay synthetic open/read results only. Never promote vendor integers to samples."""
        if method not in ('getPsyInputCurrent', 'getUsbInputCurrentNow', 'queryChargeInfo'):
            raise ValueError('unknown current reader')
        sources = ('proc',) if method == 'getPsyInputCurrent' else ('power_supply', 'oplus_chg')
        minimum = -(1 << 31)
        for source in sources:
            sample = attempts[source]
            if sample == 'open_error':
                value = minimum
                continue
            if sample == 'read_error':
                value = minimum+2
                break
            if type(sample) is not bytes or len(sample) >= 16:
                raise ValueError('unbounded vendor parse')
            digits = re.match(rb'\s*([+-]?[0-9]+)', sample)
            value = int(digits[1]) if digits else 0
            if not minimum <= value < -minimum:
                raise ValueError('outside signed int range')
            if value != minimum:
                break
        return dict(source=source, vendor_integer=value, measured_current_ua=None)

    def initial_property_mode(self, index):
        """Kernel callback result for this descriptor, before DAC changes and SELinux."""
        if type(index) is not int or not 0 <= index < 76:
            raise ValueError('outside kernel property table')
        if index not in self._readable:
            return 0
        return 0o644 if index == self._writable else 0o444

    @staticmethod
    def replay_ocp(first_size, rereads, *, device_present):
        """Model the six-byte log using read lengths only. Never issue a clear."""
        if (type(first_size) is not int or not 0 <= first_size <= 6 or type(device_present) is not bool
                or len(rereads) != first_size//2):
            raise ValueError('invalid OCP log')
        for index, length in enumerate(rereads):
            if type(length) is not int or not 0 <= length <= 6:
                raise ValueError('invalid OCP reread')
            if length < 2*(index+1):
                return dict(clear_path=False, error=-22)
        return dict(clear_path=device_present, error=None if device_present else -517)

    @classmethod
    def replay_ocp_cells(cls, first, rereads, *, device_present):
        """Decode synthetic cell copies only. Equality cannot establish atomicity."""
        if (type(first) is not bytes or not isinstance(rereads, (list, tuple))
                or any(type(cell) is not bytes for cell in rereads)):
            raise ValueError('invalid OCP cells')
        result = cls.replay_ocp(len(first), [len(cell) for cell in rereads], device_present=device_present)
        records = []
        for index, cell in enumerate(rereads):
            pair = cell[2*index:2*index+2]
            if len(pair) < 2:
                break
            a, b = pair
            records.append((a & 7, ((a >> 4) << 8) | b))
        return dict(**result, records=records, changed=any(cell != first for cell in rereads),
                    coherent_snapshot_verified=False, clear_allowed=False)

    @staticmethod
    def replay_ocp_update(previous, incoming, stores):
        """Read the shared state after a synthetic prefix of the probe's field stores."""
        if (type(previous) is not bytes or type(incoming) is not bytes or len(previous) != 12
                or len(incoming) not in (2, 4, 6) or type(stores) is not int or not 0 <= stores <= len(incoming)):
            raise ValueError('invalid OCP update')
        state = bytearray(previous)
        for i in range(stores):
            offset = (i//2)*4
            a, b = incoming[(i//2)*2:(i//2)*2+2]
            if i % 2:
                state[offset+2] = a & 7
            else:
                state[offset:offset+2] = bytes((b, a >> 4))
        records = [(state[i+2], int.from_bytes(state[i:i+2], 'little')) for i in (0, 4, 8)]
        return dict(state=bytes(state), records=records, between_fields=bool(stores % 2),
                    coherent_snapshot_verified=False, clear_allowed=False)

    @staticmethod
    def replay_reset_events(channel, reset, queued, late):
        """One bounded scan of queued entries followed by publication of late entries."""
        if (type(channel) is not int or channel not in (0, 1) or type(reset) is not int or reset > 0
                or type(queued) is not list or type(late) is not list):
            raise ValueError('invalid reset replay')
        remaining = []
        for i, entry in enumerate(queued + late):
            if type(entry) is not bytes or len(entry) != 16 or entry[15] > 1:
                raise ValueError('invalid ring entry')
            if reset == 0 and i < len(queued) and entry[15] == channel:
                entry = entry[:14] + bytes((0xff, channel))
            remaining.append(entry)
        candidates = [i for i, entry in enumerate(remaining) if entry[14:] == bytes((0x31, channel))]
        return dict(entries=remaining, callback_candidates=candidates, completion_accepted=False,
                    release_allowed=False)

    @classmethod
    def replay_consumer(cls, channel, reset, queued, late, *, callback_valid):
        """Assume the consumer runs and sees both batches. Model only 0x31 and stale tags."""
        if (type(callback_valid) is not tuple or len(callback_valid) != 2
                or any(type(v) is not bool for v in callback_valid)):
            raise ValueError('invalid callback slots')
        entries = cls.replay_reset_events(channel, reset, queued, late)['entries']
        trace = []
        cursor = 0
        for entry in entries:
            if entry[14] == 0x31:
                call = replay_event31(entry, callback_valid)
                if call is None:
                    break  # Cannot assume the indirect call returns.
                trace.append((cursor, call))
            elif entry[14] != 0xff:
                raise ValueError('unmodelled event type')
            cursor += 1
        return dict(callbacks=trace, advanced=cursor, pending=len(entries)-cursor,
                    completion_accepted=False, release_allowed=False)

    @staticmethod
    def replay_fatal_selector(sdk, codename, cmdline, bootconfig):
        """Synthetic normalized properties and byte strings, never read live boot arguments."""
        if (type(sdk) is not int or not 0 <= sdk < 1 << 31 or type(codename) is not str
                or type(cmdline) is not bytes or (bootconfig is not None and type(bootconfig) is not bytes)):
            raise ValueError('invalid selector')
        key = b'androidboot.init_fatal_panic'
        present = key in cmdline
        panic = key + b'=true' in cmdline if present else bootconfig == b'true'
        return dict(dispatch='liblog' if sdk >= 30 or codename != 'REL' else 'indirect',
                    source='cmdline' if present else 'bootconfig', panic_flag=panic,
                    active_aborter_verified=False, recovery_verified=False)

    def replay_irq(self, controller_state, status, *, flags=None, pending=False, tasklet_state=None):
        """Replay one IRQ and an optional later tasklet run. No implicit reset acknowledgement."""
        flags = self._channel_flags if flags is None else flags
        if (type(flags) is not tuple or len(flags) != 2 or type(pending) is not bool
                or any(type(v) is not int or not 0 <= v <= 0xffffffff
                       for v in (*flags, status, controller_state))
                or (tasklet_state is not None and (type(tasklet_state) is not int
                    or not 0 <= tasklet_state <= 0xffffffff))):
            raise ValueError('invalid GPI scheduling input')
        direct = min(v & 1 for v in flags) == 0
        consumers = []
        queued = False
        if controller_state > 1 and status & 8:
            if direct:
                consumers.append('irq')
            elif not pending:
                queued = pending = True
        if tasklet_state is not None:
            if not pending:
                raise ValueError('tasklet was not pending')
            pending = False
            if tasklet_state > 1:
                consumers.append('tasklet')
        return dict(consumers=consumers, queued=queued, pending=pending,
                    completion_accepted=False, release_allowed=False)

    def replay_reset_command(self, channel, controller_state, status, *, pre_hook=False, post_hook=False):
        """A command and an already delivered IRQ, with no inferred mask write."""
        if type(channel) is not int or channel not in (0, 1):
            raise ValueError('invalid GPI channel')
        if type(pre_hook) is not bool or type(post_hook) is not bool:
            raise ValueError('invalid MMIO hook state')
        steps = (['pre'] if pre_hook else []) + ['store'] + (['post'] if post_hook else [])
        return dict(**self.replay_reset_irq(controller_state, status), steps=steps,
                    command_word=(9 << 24) | channel, indirect_mask_verified=False)

    def replay_trace_registration(self, operation, result):
        """Model a flagged MMIO event with both probes present. Never install a hook."""
        if (type(operation) is not int or operation not in range(4)
                or type(result) is not int or not -(1 << 31) <= result < 1 << 31):
            raise ValueError('invalid trace operation')
        attach = operation in (0, 2)
        return dict(caller=self._trace_callers[operation], probe=self._trace_probes[operation // 2], attach=attach,
                    raw_result=result, wrapper_result=result if attach else 0,
                    registration_verified=False, release_allowed=False)

    def replay_trace_failure(self, operation, result, *, flags=0, event_count=1, shared_count=0):
        """Inject an attach error. Counts are sampled on entry to perf cleanup."""
        call = self.replay_trace_registration(operation, result)
        if (not call['attach'] or result >= 0 or type(flags) is not int or not 0 <= flags < 2**32
                or type(event_count) is not int or not 1 <= event_count < 2**31
                or type(shared_count) is not int or not 0 <= shared_count < 2**32):
            raise ValueError('invalid attach failure')
        perf = operation == 2
        helpers = [] if perf else [pc for bit, pc in ((15, 0x1eee3c), (16, 0x1eef04)) if flags & (1 << bit)]
        return dict(call, failure_pc=self._trace_errors[operation // 2], normal_helpers=helpers,
                    remaining=event_count-1 if perf else None, clear_event_pointer=perf and event_count == 1,
                    clear_shared_pointers=perf and shared_count == 0, rollback_verified=False)

    def replay_scheduler_acquire(self, selector, counts, *, failure=None):
        """One acquisition under the shared mutex, before any outer cleanup."""
        if (type(selector) is not int or selector not in (1, 2) or not isinstance(counts, (tuple, list))
                or len(counts) != 2 or any(type(n) is not int or not 0 <= n <= 0xffffffff for n in counts)
                or (failure is not None and (failure not in self._scheduler_hooks or any(counts)))):
            raise ValueError('invalid scheduler acquisition')
        updated = list(counts)
        updated[selector-1] = (updated[selector-1]+1) & 0xffffffff
        attempts = []
        for target in reversed(self._scheduler_hooks):
            if any(counts):
                break
            attempts.append(target)
            if target == failure:
                break
        return dict(counts=updated, attempts=attempts, failed=failure,
                    undo_attempts=attempts[:-1][::-1] if failure is not None else [],
                    registration_verified=False, release_allowed=False)

    def replay_scheduler_file(self, selectors, failed_hook, outer):
        """One initially idle event file with no other users or intervening changes."""
        if (not isinstance(selectors, (tuple, list)) or list(selectors) not in ([1], [2], [1, 2])
                or any(type(v) is not int for v in selectors)
                or outer not in ('enabled', 'attach_error', 'disable')):
            raise ValueError('invalid scheduler file')
        counts = [0, 0]
        mask = 0
        attempts = []
        for i, selector in enumerate(selectors):
            step = self.replay_scheduler_acquire(selector, counts, failure=None if i else failed_hook)
            counts = step['counts']
            mask |= 1 << selector
            attempts.extend(step['attempts'])
        # Failed outer attach tests the original trace flags. Disable tests
        # the per-file bits. In this replay the two selections correspond.
        flags = sum(1 << (14+selector) for selector in selectors)
        cleanup = self.replay_scheduler_cleanup(0 if outer == 'enabled' else flags, counts)
        # Only bits 0,1,2,10 at the outer attach return (before any disable).
        # Error rollback updates counters, but does not clear the two saved bits here.
        attach_bits = mask if outer == 'attach_error' else mask | 0x401
        return dict(file_acquire_mask=mask, attach_return_bits=attach_bits, registration_attempts=attempts, before_cleanup=counts,
                    remaining=cleanup['remaining'], unregister_attempts=cleanup['unregister_attempts'],
                    counter_repair_verified=False, registration_verified=False, release_allowed=False)

    def replay_scheduler_cleanup(self, flags, counts):
        """Assume no intervening users between the two independently locked helpers."""
        call = self.replay_trace_failure(0, -1, flags=flags)
        if (not isinstance(counts, (list, tuple)) or len(counts) != 2
                or any(type(n) is not int or not 0 <= n < 2**32 for n in counts)):
            raise ValueError('invalid scheduler counts')
        remaining = list(counts)
        attempts = []
        for helper in call['normal_helpers']:
            index = 0 if helper == 0x1eee3c else 1
            remaining[index] = (remaining[index]-1) & 0xffffffff
            if not any(remaining):
                attempts.extend(self._scheduler_hooks)
        return dict(remaining=remaining, unregister_attempts=attempts, rollback_verified=False,
                    release_allowed=False)

    @staticmethod
    def replay_cell_put(handle, requested, provider_refs):
        """One explicit managed put, assuming a registered resource and no concurrent puts."""
        if (any(type(v) is not int or not 0 < v < 2**64 for v in (handle, requested))
                or type(provider_refs) is not int or not 1 <= provider_refs < 2**31):
            raise ValueError('invalid cell release')
        match = handle == requested
        return dict(matched=match, managed_callback=0xc5b918 if match else None,
                    remaining=provider_refs-int(match), last_reference=match and provider_refs == 1,
                    release_observed=False, write_allowed=False)

    @staticmethod
    def replay_cooling_sysfs(state, maximum, count, status):
        """Model a parsed cur_state store. Never issue a setter or access NVMEM."""
        if (any(type(x) is not int for x in (state, maximum, count, status))
                or not -(1 << 63) <= state < 1 << 63 or not 0 <= maximum < 1 << 64
                or not 0 < count < 1 << 63 or not -(1 << 31) <= status < 1 << 31):
            raise ValueError('invalid cooling store')
        valid = 0 <= state <= maximum
        return dict(setter_under_mutex=valid, result=(status or count) if valid else -22,
                    cell_lifetime_verified=False, write_allowed=False)

    @staticmethod
    def replay_cooling_remove(events):
        """Successful GPU probe and non-null cell. Quarantine overlapping callbacks."""
        phase, running, overlap = 'bound', False, False
        waiting = False
        for event in events:
            if event == 'begin_set' and not running and phase in ('bound', 'cell_put'):
                running = True
                overlap |= phase != 'bound'
            elif event == 'end_set' and running:
                running = False
                if waiting:
                    phase, waiting = 'unbound', False
            elif event == 'put_cell' and phase == 'bound':
                phase = 'cell_put'
                overlap |= running
            elif event == 'unbind_trip' and phase == 'cell_put' and not waiting:
                # A matching trip unbind takes the setter mutex after cell put.
                if running:
                    waiting = True
                else:
                    phase = 'unbound'
            elif event == 'devres_unregister' and phase in ('cell_put', 'unbound') and not waiting:
                phase = 'released'
            else:
                raise ValueError('invalid cooling order')
        return dict(phase=phase, unbind_waiting=waiting, callback_pending=running, overlap=overlap,
                    write_allowed=False,
                    quiescence_verified=False)

    @classmethod
    def replay_backup_removal(cls, device, entries, removed):
        """Model validated unlink operations by row index. No live handles."""
        before = cls.replay_backup_lookup(-2, device, entries)
        if (not isinstance(removed, (list, tuple)) or
                any(type(i) is not int or not 0 <= i < len(entries) for i in removed) or
                len(set(removed)) != len(removed)):
            raise ValueError('invalid lookup removal')
        gone = set(removed)
        return dict(before=before['candidates'], after=[i for i in before['candidates'] if i not in gone],
                    handle_revocation_verified=False, write_allowed=False)

    @staticmethod
    def replay_backup_lookup(of_result, device, entries):
        """Replay only the named cell lookup, with supplied (device, connection) rows."""
        if (type(of_result) is not int or not -4095 <= of_result <= 0 or
                not isinstance(device, str) or not device or not isinstance(entries, (list, tuple)) or
                any(not isinstance(row, (list, tuple)) or len(row) != 2 or
                    any(not isinstance(v, str) or not v for v in row) for row in entries)):
            raise ValueError('invalid backup lookup')
        fallback = of_result not in (0, -517)
        matches = [i for i, row in enumerate(entries) if fallback and tuple(row) == (device, 'oplus_soc_backup')]
        return dict(fallback=fallback, deferred=of_result == -517, candidates=matches,
                    provider_verified=False, write_allowed=False)

    def replay_adapter_query(self, result, standard_cache, soccp_cache, *, after=None, reply=None):
        """Replay one getter with supplied post-call cache words. No request is emitted."""
        if (type(result) is not int or not -(1 << 31) <= result < 1 << 31
                or any(type(v) is not int or not 0 <= v <= 0xffffffff for v in (standard_cache, soccp_cache))
                or (after is not None and type(after) is not bool)):
            raise ValueError('invalid adapter query')
        if after is None:
            after = self._soccp
        opcode, index = (0x301, 37) if self._soccp else (0x32, 42)
        word = soccp_cache if after else standard_cache
        # A transport success can expose a previous cache value. Matching
        # callback fields alone provide no generation or freshness guarantee.
        if reply is not None and (not isinstance(reply, Reply) or any(type(v) is not int for v in
                (reply.opcode, reply.index, reply.size, reply.owner, reply.status, reply.value))):
            raise ValueError('invalid adapter reply')
        matches = (reply is not None and reply.channel == 'PMIC_RTR_ADSP_APPS'
                   and (reply.owner, reply.size, reply.opcode, reply.index, reply.status)
                   == (0x800a, 24, opcode, index, 0))
        signed = word if word < 1 << 31 else word-(1 << 32)
        return dict(request=(opcode, index), cache_index=None if result < 0 else (37 if after else 42),
                    getter_return=-1 if result < 0 else signed, matching_reply=matches,
                    selector_changed=after != self._soccp, freshness_verified=False,
                    independent_limit_verified=False, protection_verified=False)

    def replay_adapter_wait(self, generation, cached, arrivals):
        """Inject callbacks between completion reset and cache sampling.

        Epochs are test metadata. Model two successful GET paths and
        already-delivered opcode 4 notifications. No timeout is inferred.
        """
        if (type(generation) is not int or generation < 0 or type(cached) is not int
                or not 0 <= cached <= 0xffffffff):
            raise ValueError('invalid adapter wait')
        opcode, index = (0x301, 37) if self._soccp else (0x32, 42)
        wakes = []
        source = None
        for epoch, reply in arrivals:
            if (type(epoch) is not int or not 0 <= epoch <= generation or not isinstance(reply, Reply)
                    or any(type(v) is not int for v in (reply.opcode, reply.index, reply.value, reply.size,
                                                        reply.status, reply.owner))
                    or not 0 <= reply.value <= 0xffffffff):
                raise ValueError('invalid adapter callback')
            # Require a complete synthetic header. Opcode 4 bypasses the GET
            # payload checks once dispatched, without writing either cache.
            if (reply.opcode == 4 and reply.channel == 'PMIC_RTR_ADSP_APPS'
                    and reply.owner == 0x800a and reply.size >= 12):
                wakes.append(epoch)
                continue
            bound = {0x32: 76, 0x301: 135}.get(reply.opcode, 0)
            if (reply.channel != 'PMIC_RTR_ADSP_APPS' or reply.owner != 0x800a or reply.size != 24
                    or reply.status != 0 or not 0 <= reply.index < bound):
                continue
            wakes.append(epoch)
            if (reply.opcode, reply.index) == (opcode, index):
                cached, source = reply.value, epoch
        return dict(completions=wakes, cache_word=cached, source_epoch=source,
                    single_current_reply=wakes == [generation] and source == generation,
                    generation_verified=False, freshness_verified=False, protection_verified=False)

    def replay_adapter_timeout(self, generation, cached, late, retry):
        """Inject a timeout and one retry on a fixed route, assuming cache retention.

        The pre-reset callbacks can change the cache. Only post-reset callbacks
        contribute to the retry completion count. No other writers are modeled.
        """
        before = self.replay_adapter_wait(generation, cached, late)
        after = self.replay_adapter_wait(generation+1, before['cache_word'], retry)
        source = after['source_epoch']
        if source is None:
            source = before['source_epoch']
        word = after['cache_word']
        return dict(timeout_getter=self.replay_adapter_query(-110, cached, cached)['getter_return'],
                    discarded_completions=before['completions'], retry_completions=after['completions'],
                    cache_word=word, source_epoch=source,
                    retry_getter=self.replay_adapter_query(0, word, word)['getter_return']
                    if after['completions'] else None,
                    cache_invalidation_verified=False, freshness_verified=False,
                    independent_limit_verified=False, protection_verified=False)

    @staticmethod
    def replay_glink_dispatch(events):
        """Single queued frame with an initially registered client. Never dereference a stale client."""
        phase = 'queued'
        registered = True
        generation = 0
        resolved = None
        disconnects = []
        lifetime_gap = False
        for event in events:
            if event in ('endpoint_down', 'ssr_down', 'pdr_down'):
                disconnects.append(phase)
            elif event == 'unregister' and registered:
                registered = False
                lifetime_gap |= phase in ('resolved', 'running')
            elif event == 'register_same_owner' and not registered:
                generation += 1
                registered = True
            elif event == 'lookup' and phase == 'queued':
                resolved = generation if registered else None
                phase = 'resolved' if registered else 'unmatched'
            elif event == 'invoke' and phase == 'resolved':
                phase = 'running' if registered and resolved == generation == 0 else 'quarantined'
            elif event == 'return' and phase == 'running':
                phase = 'returned'
            elif event == 'retire' and phase in ('returned', 'unmatched'):
                phase = 'retired'
            else:
                raise ValueError('invalid receive order')
        return dict(resolved_generation=resolved, owner_reused=generation > 0,
                    phase=phase, disconnect_phases=disconnects, lifetime_gap=lifetime_gap,
                    frame_retired=phase == 'retired', disconnect_drain_verified=False,
                    client_lifetime_verified=False, release_allowed=False)

    @staticmethod
    def replay_glink_queue(events):
        """Serial FIFO replay for a single owner. Epochs are synthetic and not in RPMsg."""
        from collections import deque
        pending = deque()
        active = online = True
        # Model one platform teardown with no new producers. Only explicit
        # consume events retire list entries, even after a workqueue flush.
        removed = False
        generation = 0
        outcomes, registrations = [], []
        for event in events:
            if removed:
                raise ValueError('platform already removed')
            if event == 'platform_remove' and not online and not active:
                removed = True
            elif event == 'enqueue' and online:
                pending.append(generation if active else None)
            elif event == 'disconnect' and online:
                online = False
                generation += 1
            elif event == 'connect' and not online:
                online = True
            elif event == 'unregister' and active:
                active = False
            elif event == 'register' and not active:
                registrations.append(0 if online else -517)
                if online:
                    generation += 1
                    active = True
            elif event == 'consume' and pending:
                origin = pending.popleft()
                if not active:
                    outcomes.append('unmatched')
                elif origin != generation or not online:
                    outcomes.append('quarantined')
                else:
                    outcomes.append('same_generation')
            else:
                raise ValueError('invalid queue order')
        return dict(outcomes=outcomes, pending=len(pending), registrations=registrations,
                    platform_flush=removed, list_empty_verified=False,
                    reuse_drain_verified=False, freshness_verified=False, release_allowed=False)

    @classmethod
    def replay_bcc_frame(cls, frame):
        """Accept only the complete observed envelope. Message type is opaque."""
        if type(frame) is not bytes or len(frame) != 528:
            raise ValueError('incomplete or oversized BCC frame')
        if int.from_bytes(frame[:4], 'little') != 0x800a or int.from_bytes(frame[8:12], 'little') != 0x10003:
            raise ValueError('unexpected BCC route')
        length = int.from_bytes(frame[524:], 'little')
        if not 36 <= length <= 512:
            raise ValueError('invalid BCC current length')
        return dict(cls.replay_adsp_current(frame[12:12+length]), field='batt_current',
                    input_verified=False, release_allowed=False)

    @staticmethod
    def replay_adsp_current(payload):
        """Decode a complete signed field only. Never reuse an old or partial cache word."""
        if type(payload) is not bytes or not 1 <= len(payload) <= 512:
            raise ValueError('invalid ADSP payload')
        candidate = None
        if len(payload) >= 36:
            raw = int.from_bytes(payload[32:36], 'little', signed=True)
            adjusted = raw + (500 if raw > 0 else -500)
            if -(1 << 31) <= adjusted < 1 << 31:
                shifted = (adjusted * 0x10624dd3) >> 38
                candidate = shifted + int(shifted < 0)
        return dict(candidate_value=candidate, field_complete=len(payload) >= 36,
                    units_verified=False, freshness_verified=False, protection_verified=False)

    @staticmethod
    def replay_ibus_block(table, payload, transferred):
        """Decode only complete synthetic reads from the two candidate register paths."""
        if (type(table) is not int or table not in (0x17e58, 0x19330) or type(payload) is not bytes
                or type(transferred) is not int):
            raise ValueError('invalid IBUS block')
        scaled = None
        if transferred == len(payload) == 2:
            word = int.from_bytes(payload, 'big')
            if table == 0x17e58:
                scaled = word * 1875 * 0x4189375 >> 36
            else:
                scaled = (word & 0xfff) * 1875 * 0x83126f >> 33
        return dict(candidate_value=scaled, units_verified=False, read_only_verified=False,
                    physical_shunt_verified=False, write_allowed=False)

    @staticmethod
    def replay_ibus_monitor(primary, enabled, secondary, threshold, count, setting, busy):
        """Selected signed comparisons after the mode gate. Values are raw, never a USB budget."""
        if (any(type(v) is not int or not -(1 << 31) <= v < 1 << 31 for v in (primary, threshold))
                or type(enabled) is not int or enabled not in (0, 1)
                or (secondary is not None and (not enabled or type(secondary) is not int
                                               or not -(1 << 31) <= secondary < 1 << 31))
                or type(count) is not int or not 0 <= count < 0x7fffffff
                or type(setting) is not int or not 0 <= setting <= 0xffffffff or type(busy) is not bool):
            raise ValueError('invalid IBUS sample')
        other = secondary if secondary is not None else 0
        over = primary > threshold or (enabled == 1 and other > threshold)
        count = count+1 if over else 0
        reduce = count >= 3 and setting >= 31
        return dict(count=count, next_setting=30 if reduce else setting, setter_branch=reduce and not busy,
                    selected_verified=False, units_verified=False, protection_verified=False, write_allowed=False)

    def replay_adapter_reconnect(self, generation, cached, late, retry, *, work_state=1):
        """One disconnect and reconnect, assuming a retained cache and fixed route.

        Model a down-state query and one queued notification worker. A second
        disconnect can occur before it runs. A retry is supplied only when up.
        """
        if type(work_state) is not int or work_state not in (0, 1):
            raise ValueError('invalid link state')
        down = self.replay_adapter_wait(generation, cached, late)
        word = down['cache_word']
        if not work_state and retry:
            raise ValueError('retry while disconnected')
        after = self.replay_adapter_wait(generation+1, word, retry)
        source = after['source_epoch']
        retry_word = after['cache_word']
        return dict(down_sent=False, down_getter=self.replay_adapter_query(0, word, word)['getter_return'],
                    work_opcode=4 if work_state else None, work_transport_skipped=not work_state,
                    retry_getter=self.replay_adapter_query(0, retry_word, retry_word)['getter_return']
                    if after['completions'] else None,
                    source_epoch=down['source_epoch'] if source is None else source,
                    retention_verified=False, refresh_verified=False, freshness_verified=False,
                    independent_limit_verified=False, protection_verified=False)

    def replay_pps_switch(self, adapter, verification, results, replies):
        """Replay the selected switch site assuming no concurrent adapter flag change."""
        if type(adapter) is not bool or (verification is not None and
                (type(verification) is not int or not -(1 << 31) <= verification < 1 << 31)):
            raise ValueError('invalid adapter state')
        # None means this path skipped verification and kept its previous flag.
        flag = adapter if verification is None else verification > 0
        outcome = self.replay_pps_remote(results, replies)
        args = (5500, 800 if flag else 1000)
        return dict(**outcome, requested_mv_ma=args,
                    cached_mv_ma=args if outcome['setter_return'] == 0 else None,
                    measured_current_ua=None, independent_limit_verified=False)

    @staticmethod
    def review_sdam_range(bank, offset, length):
        """Compare synthetic PMK8550 ranges without opening any device."""
        if (any(type(v) is not int for v in (bank, offset, length))
                or not 0 <= bank <= 0xff00 or bank % 256 or not 0 <= offset < 256
                or not 1 <= length <= 256-offset):
            raise ValueError('invalid PMK8550 range')
        start = bank+offset
        return dict(overlaps_ocp=start < 0x707c and start+length > 0x7076,
                    writer_verified=False, write_allowed=False, clear_allowed=False)

    @staticmethod
    def replay_ocp_storage(size):
        """Check just the six-byte OCP range against the provider's reported capacity."""
        if type(size) is not int or not 0 <= size <= 255*32 or size % 32:
            raise ValueError('invalid SDAM capacity')
        return dict(range_fits=0x76+6 <= 0x40+size, writer_verified=False,
                    write_allowed=False, clear_allowed=False)

    @staticmethod
    def replay_inline_cleanup(pointer):
        """Classify the four selected init cleanup sites, leaving replacement tables unknown."""
        if pointer not in ('null', 'original', 'replacement'):
            raise ValueError('unknown init object')
        return dict(slot={'null': None, 'original': 32, 'replacement': 40}[pointer],
                    initial_target=0x7a108 if pointer == 'original' else None,
                    active_aborter_verified=False)

    @classmethod
    def replay_init_config(cls, during, after):
        """Independently sample the callable during import and again at cleanup."""
        cls.replay_inline_cleanup(during)
        cleanup = cls.replay_inline_cleanup(after)
        return dict(invoke_slot=None if during == 'null' else 48,
                    initial_invoke=0x170a14 if during == 'original' else None,
                    cleanup=cleanup, replacement_excluded=False, active_aborter_verified=False)

    @staticmethod
    def replay_event_socket(readback, *, force_ok=True, passcred_ok=True, bind_ok=True):
        """The 16 MiB caller after successful initial buffer set and readback."""
        if (type(readback) is not int or not 0 <= readback < 2**31
                or any(type(v) is not bool for v in (force_ok, passcred_ok, bind_ok))):
            raise ValueError('invalid socket result')
        force = readback < 2*(1 << 24)
        bind = not force or force_ok
        return dict(force_attempted=force, bind_attempted=bind, closed=not (bind and bind_ok),
                    passcred_result=passcred_ok if bind else None, sender_verified=False,
                    effective_size_verified=False)

    @classmethod
    def replay_device_sender(cls, path, received, pointer, *, control_len, control_type, uid, port, groups):
        """Synthetic decoded recvmsg metadata for the multicast caller. None means no control header."""
        if (type(received) is not bytes or len(received) > 8192 or
                any(type(v) is not int or not 0 <= v < 2**32 for v in (control_len, uid, port, groups)) or
                (control_type is not None and type(control_type) is not int)):
            raise ValueError('invalid sender metadata')
        copied = bool(received) and control_len >= 16 and control_type == 2
        rejected = bool(received) and not (copied and port == 0 and groups != 0)
        event = cls.replay_device_receive(path, b'' if rejected else received, pointer)
        return dict(event, copied_uid=uid if copied else None, buffer_cleared=rejected,
                    reject_errno=5 if rejected else None, uid_filter_verified=False)

    @classmethod
    def replay_device_receive(cls, path, received, pointer):
        """Replay selected fields of one supplied receive buffer, without device I/O."""
        if type(received) is not bytes or len(received) > 8192:
            raise ValueError('invalid receive buffer')
        status = 1 if not received else 2 if len(received) == 8192 else 0
        fields = {}
        if status == 0:
            for item in received.split(b'\0'):
                if not item:
                    break
                key, sep, value = item.partition(b'=')
                if sep and key in (b'ACTION', b'DEVPATH', b'SUBSYSTEM'):
                    fields[key.decode('ascii')] = value
        return dict(cls.replay_device_callback(path, status, pointer), parse_result=status,
                    fields=fields, sender_verified=False)

    @classmethod
    def replay_device_callback(cls, path, parse_result, pointer):
        """Inspect one parsed device event without opening or writing uevent."""
        if path not in ('scan', 'poll') or type(parse_result) is not int or parse_result not in (0, 1, 2):
            raise ValueError('invalid device event')
        cls.replay_inline_cleanup(pointer)
        dispatch = parse_result == 0
        return dict(call_site=(0x1339c0 if path == 'scan' else 0x133d24) if dispatch and pointer != 'null' else None,
                    original_target=0xda9e0 if dispatch and pointer == 'original' else None,
                    empty_callable=dispatch and pointer == 'null', active_aborter_verified=False)

    def replay_pps_remote(self, results, replies):
        """Synthetic return codes and one optional callback per wait. No transport."""
        if (not isinstance(results, (list, tuple)) or len(results) != 2
                or any(type(rc) is not int or not -(1 << 31) <= rc < 1 << 31 for rc in results)
                or not isinstance(replies, (list, tuple)) or len(replies) != 2):
            raise ValueError('invalid PPS attempts')
        opcode, first, second = self._pps_route
        wakeups, matching = [], []
        for index, reply in zip((first, second), replies):
            if reply is not None and (not isinstance(reply, Reply) or any(type(v) is not int for v in
                    (reply.opcode, reply.index, reply.status, reply.size, reply.owner))):
                raise ValueError('invalid PPS callback')
            # At the callback boundary, both success branches signal the same completion.
            wake = (reply is not None and reply.opcode in (0x33, 0x300)
                    and reply.size == 24 and reply.status == 0)
            wakeups.append(wake)
            matching.append(wake and reply.opcode == opcode and reply.index == index
                            and reply.owner == 0x800a and reply.channel == 'PMIC_RTR_ADSP_APPS')
        return dict(opcode=opcode, attempted=[first, second], setter_return=-1 if min(results) < 0 else 0,
                    success_completions=wakeups, matching_fields=matching, generation_verified=False,
                    application_verified=False, protection_verified=False, shunt_mohm=None)

    @staticmethod
    def replay_pps_selector(*, gauge_ok, child_exists):
        """Select a node only. Property lookup and calibration remain unverified."""
        if type(gauge_ok) is not bool or type(child_exists) is not bool:
            raise ValueError('invalid PPS selector')
        return dict(child_lookup=gauge_ok, node='child' if gauge_ok and child_exists else 'parent',
                    shunt_mohm=None, protection_verified=False)

    def replay_reset_irq(self, controller_state, status, *, shadow=0x4f, register=0, enable=None):
        """Replay an already delivered IRQ. A software mask never proves drain."""
        if (any(type(v) is not int or not 0 <= v < 1 << 32 for v in (shadow, register))
                or (enable is not None and type(enable) is not bool)):
            raise ValueError('invalid interrupt mask')
        requested = None
        if enable is not None:
            shadow = (shadow & ~8) | (8 if enable else 0)
            requested = (register & ~127) | (shadow & 127)
        return dict(**self.replay_irq(controller_state, status), shadow=shadow,
                    requested=requested, mask_readback_verified=False)

    @staticmethod
    def replay_pps_impedance(vac, iin, status):
        """Synthetic successful IC replies, with ARM64 low-word arithmetic and SDIV."""
        if (any(type(v) is not int or not -(1 << 31) <= v < 1 << 31 for v in (vac, iin))
                or type(status) is not int or not 0 <= status < 1 << 32):
            raise ValueError('invalid PPS reply')
        numerator = (((status & 65535) - vac) * 1000) & 0xffffffff
        if numerator >= 1 << 31:
            numerator -= 1 << 32
        quotient = abs(numerator) // abs(iin) if iin else 0
        if (numerator < 0) != (iin < 0):
            quotient = -quotient
        if quotient == 1 << 31:
            quotient = -(1 << 31)
        return dict(callback_value=max(0, quotient), zero_divisor=iin == 0, shunt_mohm=None,
                    measured_current_ua=None, protection_verified=False)

    @staticmethod
    def replay_spmi_read(address, length, *, fail_at=None):
        """Bounded extended-regmap read requests. Never issue a bus operation."""
        if (type(address) is not int or type(length) is not int or address < 0
                or not 1 <= length <= 256 or address + length > 65536
                or (fail_at is not None and (type(fail_at) is not int or fail_at < 0))):
            raise ValueError('invalid SPMI range')
        chunks = []
        done = 0
        while done < length:
            start = address + done
            size = min(length-done, 16 if start <= 255 else 8)
            chunks.append((start, size, 0x20 if start <= 255 else 0x38))
            if fail_at == len(chunks)-1:
                break
            done += size
        if done == length and fail_at is not None:
            raise ValueError('missing SPMI failure site')
        return dict(requests=chunks, completed_bytes=done, coherent_snapshot_verified=False,
                    clear_allowed=False)

    @staticmethod
    def replay_logging_calls(sites):
        """Ordered synthetic calls in one process. A new setter precedes the once guard."""
        handlers = {0x7a020: 'default', 0x133e54: 'default', 0x8e298: 'pid_aware', 0x8e49c: 'pid_aware'}
        current = None
        changes = 0
        for site in sites:
            if type(site) is not int or site not in handlers:
                raise ValueError('unknown logging caller')
            new = handlers[site]
            if current is not None and current != new:
                changes += 1
            current = new
        return dict(last_requested=current, changes=changes, active_aborter_verified=False,
                    recovery_verified=False)

    @classmethod
    def replay_stage_logging(cls, *, exec_succeeded, null_open_failed=False):
        """Model the normal setup path and a fresh logging history after exec."""
        if type(exec_succeeded) is not bool or type(null_open_failed) is not bool:
            raise ValueError('invalid init stage result')
        if null_open_failed and exec_succeeded:
            raise ValueError('cannot assume progress beyond fatal stdio failure')
        site = 0x8e298 if null_open_failed else 0x8e49c
        return dict(setup=cls.replay_logging_calls([site]), setup_site=site,
                    second_stage=cls.replay_logging_calls([0x8e49c]) if exec_succeeded else None,
                    policy_accepted=False, active_aborter_verified=False)

    @staticmethod
    def replay_timeout(reset, allocate, start):
        """One channel after a failed stop. A later successful return can mask that error."""
        stages = []
        for name, result in [('reset', reset), ('allocate', allocate), ('start', start)]:
            if type(result) is not int or result > 0:
                raise ValueError('invalid recovery result')
            stages.append(name)
            if result:
                break
        return dict(stages=stages, terminate_result=result, stop_confirmed=False, release_allowed=False)

    @staticmethod
    def replay_stop(generation, channel, cached_state, notifications):
        """Inject IRQs between completion reset and the waiter reading the channel state.

        Generation tags belong to the test harness. The observed driver cannot supply them.
        """
        if (type(generation) is not int or generation < 0 or type(channel) is not int
                or channel not in (0, 1) or type(cached_state) is not int or not 0 <= cached_state < 16):
            raise ValueError('invalid stop request')
        state, wakeups, matching = cached_state, 0, False
        for epoch, source, value in notifications:
            if (type(epoch) is not int or epoch < 0 or type(source) is not int or source not in (0, 1)
                    or type(value) is not int or not 0 <= value < 16):
                raise ValueError('invalid channel completion')
            wakeups += 1
            if source == channel:
                state = value
                matching = epoch == generation
        return dict(state=state, driver_check=bool(wakeups) and state == 3,
                    single_matching_ack=wakeups == 1 and matching and state == 3,
                    release_allowed=False)

    @staticmethod
    def replay_shutdown(generation, events):
        """Synthetic sequencing contract. No observation here updates the hardware snapshot."""
        if type(generation) is not int or generation < 0:
            raise ValueError('invalid generation')
        seen = set()
        prerequisites = {
            'block_publication': set(),
            'mask_irq': set(),
            'sync_irq': {'block_publication', 'mask_irq'},
            'drain_tasklet': {'sync_irq'},
            'free_ring': {'drain_tasklet'},
            'unsubscribe': set(),
            'join_dispatch': {'unsubscribe'},
            'stop_requested': set(),
            'thread_exited': {'stop_requested', 'join_dispatch'},
            'block_retry': set(),
            'cancel_work_sync': {'thread_exited', 'block_retry'},
        }
        running = False
        retry_pending = False
        for epoch, action in events:
            if type(epoch) is not int or epoch != generation:
                return False
            if action == 'retry_queued' and running and 'block_retry' not in seen and not retry_pending:
                retry_pending = True
                continue
            if action == 'worker_enter' and not running and 'cancel_work_sync' not in seen:
                retry_pending = False
                running = True
                continue
            if action == 'worker_return' and running:
                running = False
                continue
            if action == 'upload_complete' and running:
                continue  # A counter write still follows the notification.
            if action == 'cancel_work_sync':
                if running or not prerequisites[action] <= seen:
                    return False
                retry_pending = False
            if (action not in prerequisites
                    or action in seen or not prerequisites[action] <= seen):
                return False
            seen.add(action)
        return not retry_pending and seen == prerequisites.keys()

    def unresolved(self):
        return sorted(key for key, value in self._checks.items() if value is not True)

    def snapshot(self):
        return self._evidence


def exercise(product, trees, observe, odm=None):
    hal = WaffleHal(product, trees, observe)
    if odm is not None:
        hal.review_odm(odm)
    link = Link.from_board(trees['topology']['usb2'])
    service = UsbService(link, hal)
    link.vbus(False)
    link.vbus(True)
    generation = link.vbus(False)
    link.finish_step(generation, link.isolation, True)
    service.finish_drain(generation, True)
    return dict(model=product['model'], device=product['device'], mode='offline',
                vendor_unresolved=hal.unresolved(), **service.status())


if __name__ == '__main__':
    folder = Path(sys.argv[1])
    product = Path(__file__).resolve().parents[3] / 'platform/oneplus12/waffle.json'
    odm = folder/'odm.json'
    print(json.dumps(exercise(json.loads(product.read_text()), json.loads((folder/'trees.json').read_text()),
                              json.loads((folder/'observe.json').read_text()),
                              json.loads(odm.read_text()) if odm.exists() else None), indent=2, sort_keys=True))
