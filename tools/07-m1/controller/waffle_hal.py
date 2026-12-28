"""Local PJD110 adapter for the offline diagnostic contract. No Binder or device access."""
from collections import deque
import json
import re
import struct
from pathlib import Path
import sys

if __package__:
    from .gauge_profile import gauge_functions
    from .registration import replay_event31
    from .link import Link, Reply
    from .usb_service import UsbEvidence, UsbService
else:
    from gauge_profile import gauge_functions
    from registration import replay_event31
    from link import Link, Reply
    from usb_service import UsbEvidence, UsbService


class WaffleHal:
    PROFILE_SELECTORS = (0, 0, 2, 2, 0, 1, 2)

    def __init__(self, product, trees, observe):
        expected = dict(device='waffle', model='PJD110', product='OP5929L1',
                        vendor_device='OP595DL1', soc='SM8650', abi='arm64-v8a')
        if any(product.get(k) != v for k, v in expected.items()):
            raise ValueError('unsupported product')
        candidates = {f'board{i}.dtbo': [22825 if i < 15 else 22877] for i in (3, 7, 11, 15, 19, 23)}
        if trees.get('candidates') != candidates:
            raise ValueError('unexpected waffle project mapping')
        self.projects = sorted({ids[0] for ids in candidates.values()})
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
        self.pmic_nodes = {0: '/soc/qcom,spmi@c42d000/qcom,pmk8550@0',
                           7: '/soc/qcom,spmi@c42d000/qcom,pm8550b@7'}
        if (topology['protection'].get('pmic_nodes') != list(self.pmic_nodes.values())
                or topology['protection'].get('remote_model_verified') is not False):
            raise ValueError('unreviewed PMIC identity')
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
        remote = evidence.get('remote_current')
        if not isinstance(remote, dict) or not {
            'file', 'sha256', 'partition_sha256', 'usb_iin_adc_log_unit', 'battery_status_log_unit',
            'project_gauge_offset', 'bcc_current_multiplier', 'bcc_gauge_offset', 'rsns_slot',
            'adsp_platform', 'aicl_descriptor', 'smb_ocp_candidate',
            'project_candidates', 'gauge_registers', 'sdam_address_offset', 'icl_config_reads',
            'ocp_target', 'rsns_models', 'rsns_read_argument', 'rsns_tenths', 'hardware_feedback_verified',
            'bcc_unit_verified', 'shunt_verified', 'independent_protection_verified', 'sample_source_verified',
        }.issubset(remote):
            raise ValueError('incomplete ADSP current evidence, regenerate the OTA report')
        if (remote['file'] != 'image/adsp.b17'
                or remote['sha256'] != 'f5024d5b6a5dcacef936ccecfb72b659fde377e2341e9d6e1ca9ad22c8c68e86'
                or remote['partition_sha256'] != '89ee411d2cf9f6afad7674c4dc6cc8fbfc08e412d7fb4ae62d6fafa897383167'
                or (remote['usb_iin_adc_log_unit'], remote['battery_status_log_unit']) != ('mA', 'uA')
                or (remote['project_gauge_offset'], remote['bcc_current_multiplier'],
                    remote['bcc_gauge_offset'], remote['rsns_slot'], remote['ocp_target']) !=
                   (75, -1000, 68, 68, 'otg')
                or remote['adsp_platform'] != dict(model='qcom,lanai-mtp', platform_id=4,
                    ovp_fet_cfg=1, trace_resis_setting=0, live_selection_verified=False)
                or remote['adsp_platform']['live_selection_verified'] is not False
                or remote['aicl_descriptor'] != [0x2962, 63]
                or remote['smb_ocp_candidate'] != [75, 0x3010, 2]
                or remote['project_candidates'] != self.projects
                or remote['gauge_registers'] != [12, 16, 20] or remote['sdam_address_offset'] != 6
                or remote['icl_config_reads'] != [[0x1370, 127], [0x2952, 255]]
                or remote['rsns_models'] != [74, 76] or remote['rsns_read_argument'] != 0x86bf
                or remote['rsns_tenths'] != [10, 20, 25] or remote['hardware_feedback_verified'] is not False
                or any(remote[k] is not False for k in ('bcc_unit_verified', 'shunt_verified',
                                                        'independent_protection_verified', 'sample_source_verified'))):
            raise ValueError('unreviewed ADSP current evidence')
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

    def replay_scheduler_retry(self, selectors, failed_hook, outer):
        """Repeat normal enable with unchanged selectors and no other users."""
        first = self.replay_scheduler_file(selectors, failed_hook, outer)
        if outer == 'enabled':
            # Bit zero bypasses both helpers even when a nested hook failed.
            retry = []
            counts = first['remaining']
        else:
            # Outer error leaves bit zero clear. Disable also clears it.
            # Model a second successful attach with no further injected errors.
            second = self.replay_scheduler_file(selectors, None, 'enabled')
            retry = second['registration_attempts']
            counts = second['remaining']
        return dict(first=first, retry_attempts=retry, remaining=counts,
                    registration_verified=False, release_allowed=False)

    def replay_scheduler_users(self, events):
        """One event per locked selector operation. A user may hold both selectors."""
        holders = set()
        unregister_faults = []
        counts = [0, 0]
        steps = []
        for event in events:
            if not isinstance(event, tuple) or len(event) != 4:
                raise ValueError('invalid scheduler operation')
            action, user, selector, failure = event
            if type(user) is not str or not user or type(selector) is not int or selector not in (1, 2):
                raise ValueError('invalid scheduler user')
            key = (user, selector)
            if action == 'acquire' and key not in holders:
                step = self.replay_scheduler_acquire(selector, counts, failure=failure)
                holders.add(key)
                counts = step['counts']
                steps.append(dict(counts=counts, register=step['attempts'], undo=step['undo_attempts'],
                                  unregister=[]))
            elif action == 'release' and key in holders:
                step = self.replay_scheduler_cleanup(1 << (14+selector), counts)
                if failure is not None:
                    # Assume continuation after a kernel warning. This does not
                    # establish that a live kernel would actually continue.
                    if (type(failure) is not tuple or len(failure) != 2
                            or failure[0] not in step['unregister_attempts']
                            or failure[1] not in ('missing_array', 'allocation_failure')):
                        raise ValueError('invalid last-user fault')
                    missing = failure[1] == 'missing_array'
                    unregister_faults.append(dict(hook=failure[0], warning=missing,
                                                  returned=-2 if missing else 0,
                                                  in_place_stub=not missing))
                holders.remove(key)
                counts = step['remaining']
                steps.append(dict(counts=counts, register=[], undo=[], unregister=step['unregister_attempts']))
            else:
                raise ValueError('unbalanced scheduler operation')
        return dict(steps=steps, remaining=counts, unregister_faults=unregister_faults,
                    registration_verified=False, release_allowed=False)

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
        readers = wakeups = 0
        for event in events:
            if event == 'begin_show' and phase in ('bound', 'cell_put', 'unbound'):
                readers += 1
            elif event == 'end_show' and readers:
                readers -= 1
            elif event == 'begin_set' and not running and phase in ('bound', 'cell_put', 'unbound'):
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
            elif event == 'remove_groups' and phase in ('cell_put', 'unbound') and not waiting:
                # Ordinary kernfs references only. A self-removing callback
                # or an explicitly broken active reference is outside this model.
                phase = 'draining' if running or readers else 'groups_removed'
            elif event == 'free_stats' and phase == 'groups_removed':
                phase = 'stats_freed'
            elif event == 'put_device' and phase == 'stats_freed':
                phase = 'released'
            elif event == 'devres_unregister' and phase in ('cell_put', 'unbound') and not waiting:
                # Compact replay of the same three teardown steps.
                if running or readers:
                    raise ValueError('active sysfs operation')
                phase = 'released'
            else:
                raise ValueError('invalid cooling order')
            if phase == 'draining' and not running and not readers:
                # Only the decrement to the bias wakes the root waitqueue.
                wakeups += 1
                phase = 'groups_removed'
        return dict(phase=phase, unbind_waiting=waiting, callback_pending=running or bool(readers),
                    sysfs_waiting=phase == 'draining', readers=readers, overlap=overlap,
                    wakeups=wakeups, active_refs=readers+int(running),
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
    def replay_rx_pending(events):
        """Synthetic single producer. Start clears pending and snapshots a finite batch."""
        producer = True
        pending = running = False
        receiving = closing = False
        frames = batch = consumed = 0
        queue_results = []
        for event in events:
            if event == 'begin_rx' and producer and not receiving:
                receiving = True
            elif event == 'end_rx' and receiving:
                receiving = False
                if closing:
                    producer = closing = False
            elif event == 'publish' and producer:
                # An existing callback can still enqueue while destroy waits.
                frames += 1
                queue_results.append(not pending)
                pending = True
            elif event == 'start' and pending and not running:
                pending, running = False, True
                batch, frames = frames, 0
            elif event == 'finish' and running:
                consumed += batch
                batch, running = 0, False
            elif event == 'unregister_rpmsg' and producer and not closing:
                closing = receiving
                producer = receiving
            else:
                raise ValueError('invalid RX work sequence')
        return dict(queue_results=queue_results, consumed=consumed, outstanding=frames+batch,
                    pending=pending, running=running, producer_registered=producer,
                    destroy_waiting=closing, receiving=receiving,
                    callback_drain_verified=False, release_allowed=False)

    @staticmethod
    def replay_probe_retirement(path, events):
        """One pre-existing reader and one array, including delayed early-list submission."""
        if path not in ('early', 'replacement', 'stub'):
            raise ValueError('invalid probe retirement')
        state = {'early': 'held', 'replacement': 'rcu', 'stub': 'in_place'}[path]
        reader = True
        for event in events:
            if event == 'reader_return' and reader:
                reader = False
            elif event == 'enable_retirement' and state == 'held':
                state = 'rcu'
            elif event == 'rcu_callback' and state == 'rcu':
                state = 'srcu'
            elif event == 'srcu_callback' and state == 'srcu' and not reader:
                state = 'freed'
            else:
                raise ValueError('invalid probe retirement order')
        return dict(array_state=state, srcu_reader_running=reader,
                    all_callbacks_drained=False, release_allowed=False)

    @staticmethod
    def replay_glink_id_reuse(cursor, occupied, remote_id, *, old_local, old_remote, peer_busy=False):
        """Independent ID allocation attempts. Old IDs are synthetic test inputs."""
        if (type(peer_busy) is not bool
                or any(type(i) is not int or not 0 <= i <= 65535 for i in (remote_id, old_remote))
                or type(cursor) is not int or not 0 <= cursor <= 65536
                or type(old_local) is not int or not 1 <= old_local <= 65535
                or type(occupied) is not set
                or any(type(i) is not int or not 1 <= i <= 65535 for i in occupied)):
            raise ValueError('invalid GLINK allocation')
        start = max(cursor, 1)
        local = next((i for span in (range(start, 65536), range(1, start))
                      for i in span if i not in occupied), None)
        # The remote allocation targets one exact peer-provided number.
        return dict(local_id=local, next_cursor=cursor if local is None else local+1,
                    remote_id=None if peer_busy else remote_id, late_ack_matches_new=old_local == local,
                    late_close_matches_new=not peer_busy and old_remote == remote_id,
                    generation_verified=False, release_allowed=False)

    @staticmethod
    def replay_aicl_threshold(raw, status):
        """USB descriptor only. Discard failed and out-of-range samples before decoding."""
        if (type(raw) is not int or not 0 <= raw <= 255
                or type(status) is not int or not 0 <= status <= 65535):
            raise ValueError('invalid AICL sample')
        mv = None
        if not status:
            if raw > 63:
                status = 514
            elif raw <= 6:
                mv = 4100 + raw*100
            elif raw <= 46:
                mv = 3400 + raw*200
            else:
                mv = raw*400 - 6000
        return dict(status=status, threshold_mv=mv, measured_mv=None, input_limit_ma=None,
                    input_cutoff_verified=False, release_allowed=False)

    @staticmethod
    def replay_usb_fault(flags, partner, qc, *, read_status=0, first_write_status=0):
        """Trace conditional calls as data only. Failed reads leave the branch unknown."""
        if (any(type(x) is not int or not 0 <= x <= 255 for x in (flags, partner, qc))
                or any(type(x) is not int or not 0 <= x <= 65535 for x in (read_status, first_write_status))):
            raise ValueError('invalid USB fault sample')
        writes = []
        early = False
        if not read_status and flags & 4 and partner == 11:
            code = qc & 15
            if code in (2, 4):
                # The firmware accumulates the first result and still makes the second call.
                writes = [(0x294c, 64 if code == 4 else 0), (0x2945, 1)]
            else:
                early = True
        if first_write_status and not writes:
            raise ValueError('write error without an observed branch')
        return dict(write_arguments=None if read_status else writes, first_write_status=first_write_status,
                    threshold_requested=None if read_status else not early and bool(flags & 2),
                    overvoltage_checked=None if read_status else not early and bool(flags & 8),
                    input_cutoff_verified=False, release_allowed=False)

    @staticmethod
    def replay_smb_latch(subtype, sample, statuses, *, slot_present):
        """The log labels a bit in the SMB path. This cannot identify a board trip."""
        if (type(slot_present) is not bool or type(statuses) is not tuple or len(statuses) != 4
                or any(type(s) is not int or not 0 <= s <= 65535 for s in statuses)
                or any(type(x) is not int or not 0 <= x <= 255 for x in (subtype, sample))):
            raise ValueError('invalid SMB latch evidence')
        valid = subtype == 75 and slot_present and not any(statuses)
        return dict(candidate_latch=bool(sample & 4) if valid else None, device_present_verified=False,
                    hardware_feedback_verified=False, independent_protection_verified=False,
                    shunt_verified=False, release_allowed=False)

    @staticmethod
    def replay_smb_selection(platform, layout, ovp_fet, project_byte, subtype, *, final_status):
        """Conditional firmware branches only. No live selection from an overlay name."""
        if (any(type(x) is not int or not 0 <= x <= 255
                for x in (platform, layout, ovp_fet, project_byte, subtype))
                or type(final_status) is not int or not 0 <= final_status <= 65535):
            raise ValueError('invalid SMB configuration')
        family = None
        if platform in (1, 8, 21, 34) and layout == 0:
            if ovp_fet == 0:
                family = 'smb139x'
            elif project_byte == 0:
                family = 'smb150x'
        # Assume successful preliminary reads. The readiness byte precedes two helpers.
        ready = family == 'smb150x' and subtype == 75
        return dict(candidate_family=family, ready_before_final=ready,
                    candidate_latch_reader=ready and final_status == 0,
                    live_selection_verified=False, release_allowed=False)

    @staticmethod
    def replay_smb_irq(ack_status, event_status, *, observed_after=None):
        """Assume the subtype-75 index-two callback ran. No readback occurs inside it."""
        if (any(type(x) is not int or not 0 <= x <= 65535 for x in (ack_status, event_status))
                or (observed_after is not None and
                    (type(observed_after) is not int or not 0 <= observed_after <= 255))):
            raise ValueError('invalid SMB IRQ evidence')
        return dict(ack_argument=0x3014, mask=4, ack_status=ack_status,
                    event_attempted=15, event_status=event_status, callback_status=0,
                    subsequent_bit=None if observed_after is None else bool(observed_after & 4),
                    latch_clear_verified=False, input_cutoff_verified=False, release_allowed=False)

    @staticmethod
    def replay_smb_events(mask, current, target, *, parallel_smb=None,
                          screen_flag=None, vin_word=None, vin_status=None):
        """One wait result. State bytes are snapshots at event 15, after earlier events."""
        if (type(mask) is not int or not 0 <= mask <= 0xffffffff
                or any(type(x) is not int or not 0 <= x <= 255 for x in (current, target))
                or any(x is not None and type(x) is not bool
                       for x in (parallel_smb, screen_flag))
                or (vin_status is not None and (type(vin_status) is not int or not 0 <= vin_status <= 65535))
                or (vin_word is not None and
                    (type(vin_word) is not int or not 0 <= vin_word <= 0xffffffff))):
            raise ValueError('invalid charger event snapshot')
        events = [] if mask & 1 else [i for i in range(1, 25) if mask & (1 << i)]
        # State seven compares the raw output even on failure. None means missing evidence.
        vin_compared = (15 in events and current == target == 7 and parallel_smb is True
                        and screen_flag is True and vin_word is not None)
        parent = request = None
        if 15 not in events:
            route = 'exit' if mask & 1 else 'absent'
        elif current not in (6, 7, 8):
            route = 'unmodeled'
        elif current != target:
            route = 'transition'
        elif current == 6:
            route, request = 'cv', 1
        elif parallel_smb is None:
            route = 'unknown'
        elif not parallel_smb:
            route, parent = 'parent_fallback', 4
        elif screen_flag is None:
            route = 'unknown'
        elif not screen_flag:
            route = 'bypass_switch'
        elif current == 7 and vin_word is None:
            route = 'unknown'
        elif current == 7 and vin_word <= 9999:
            route, parent = 'parent_fallback', 2
        else:
            route, request = ('cv_wls' if current == 7 else 'cv_dx_wls'), 1
        return dict(events=events, route=route, requested_substate=request, requested_parent=parent,
                    vin_compared=vin_compared,
                    vin_read_ok=vin_status == 0 if vin_compared and vin_status is not None else None,
                    latch_clear_verified=False, input_cutoff_verified=False, release_allowed=False)

    @classmethod
    def replay_cv_irq(cls, substate, rt, fault, config, iin_ma, statuses, *, slot_present):
        """State six, event 15, subtype 75. Assume successful prior state exit."""
        if (type(substate) is not int or not 0 <= substate <= 4
                or any(type(v) is not int or not 0 <= v <= 255 for v in (fault, config))
                or type(iin_ma) is not int or not -(1 << 31) <= iin_ma < (1 << 31)):
            raise ValueError('invalid CV IRQ trace')
        latch = cls.replay_smb_latch(75, rt, statuses, slot_present=slot_present)
        # A missing callback and an error both leave the caller's initial byte intact.
        request = 2
        if latch['candidate_latch'] is not None:
            if iin_ma <= 299:
                request = 0
            if fault & config & 1:
                request = 0
            elif fault & 128:
                request = 1
            if latch['candidate_latch']:
                request = 1
        return dict(handler='main' if substate == 1 else 'init',
                    candidate_latch=latch['candidate_latch'], request=request,
                    adjustment={0: 'increase', 1: 'decrease', 2: None}[request],
                    next_target=4 if request == 2 else 1, handler_status=0,
                    latch_clear_verified=False, input_cutoff_verified=False, release_allowed=False)

    @staticmethod
    def replay_cv_four(previous, *, exit_status):
        """State six only. Replay an already requested target four."""
        if (type(previous) is not int or not 0 <= previous <= 4
                or type(exit_status) is not int or not 0 <= exit_status <= 65535
                or (previous == 4 and exit_status)):
            raise ValueError('invalid CV transition')
        entered = previous != 4 and not exit_status
        return dict(handler='main' if previous == 4 else 'init' if entered else 'exit_failed',
                    current=4 if entered else previous, step_write=20 if entered else None,
                    interval_write=300 if entered else None, status=exit_status,
                    input_cutoff_verified=False, release_allowed=False)

    @staticmethod
    def replay_wireless_irq(state, requests, *, previous=2, toggle_flags=(False, False),
                            dx_double=False):
        """Event 15 after screening. Use post-query bytes, including defaults for skipped slots."""
        if (type(state) is not int or state not in (7, 8)
                or type(requests) is not tuple or len(requests) != (3 if state == 7 else 2)
                or any(type(x) is not int or x not in (0, 1, 2) for x in (*requests, previous))
                or type(toggle_flags) is not tuple or len(toggle_flags) != 2
                or any(type(x) is not bool for x in toggle_flags) or type(dx_double) is not bool
                or (state == 7 and dx_double) or (state == 8 and any(toggle_flags))):
            raise ValueError('invalid wireless IRQ evidence')
        request = 1 if 1 in requests else 0 if 0 in requests else 2
        # Neither neutral-after-increase path stores the neutral request.
        repeat = request == 2 and previous == 0
        adjustment = 'increase' if repeat else ('increase', 'decrease', None)[request]
        return dict(request=request, retained=previous if repeat else request,
                    adjustment=adjustment, double_step=dx_double and request == 0,
                    next_target=4 if adjustment is None else 1,
                    toggle_attempted=any(toggle_flags), handler_status=0,
                    input_cutoff_verified=False, release_allowed=False)

    @classmethod
    def replay_dx_limit(cls, limit, offset, master, slave, *, prior_slave, requests,
                        previous=2, low_master_retry=False):
        """Post-retry current words. None means the slave checks skipped its update."""
        words = (limit, offset, master) if slave is None else (limit, offset, master, slave)
        if (any(type(x) is not int or not -(1 << 31) <= x < (1 << 31) for x in words)
                or type(prior_slave) is not bool or type(low_master_retry) is not bool):
            raise ValueError('invalid DX current snapshot')
        if slave is not None:
            limit = int(limit / 2)
        threshold = ((limit + offset + (1 << 31)) & 0xffffffff) - (1 << 31)
        master_flag = master > threshold
        slave_flag = prior_slave if slave is None else slave > threshold
        override = master_flag or slave_flag
        if override:
            if requests is not None:
                raise ValueError('DX override bypasses queries')
            requests = (1 if master_flag else 2, 1 if slave_flag else 2)
        irq = cls.replay_wireless_irq(8, requests, previous=previous,
                                     dx_double=low_master_retry and master <= 299)
        return dict(irq, threshold=threshold, retained_slave=slave_flag,
                    query_bypassed=override, independent_protection_verified=False)

    @classmethod
    def replay_dx_reentry(cls, limit, offset, master, slave, *, prior, requests):
        """Replay the observed DX entry stores only. Assume no other writer during reentry."""
        if (type(prior) is not dict or type(prior.get('retained_slave')) is not bool
                or type(prior.get('retained')) is not int or prior['retained'] not in (0, 1, 2)):
            raise ValueError('invalid DX history')
        return cls.replay_dx_limit(limit, offset, master, slave, prior_slave=prior['retained_slave'],
                                   previous=prior['retained'], requests=requests)

    @staticmethod
    def replay_adc_registration(logical, *, handle_ok, lookup_status, previous=False):
        """One logical entry in the per-name pass. Supply the DAL result as evidence."""
        rows = {46: (14, 0x17), 55: (3, 6), 56: (3, 6)}
        if (type(logical) is not int or logical not in rows or type(handle_ok) is not bool
                or type(previous) is not bool or (not handle_ok and lookup_status is not None)
                or (handle_ok and (type(lookup_status) is not int
                                   or not -(1 << 31) <= lookup_status < (1 << 32)))):
            raise ValueError('invalid ADC registration')
        index, code = rows[logical]
        available = lookup_status == 0 if handle_ok else previous
        return dict(physical_index=index, channel=code, availability_bit=available,
                    pass_status=0 if handle_ok else 512, lookup_attempted=handle_ok,
                    current_lookup_ok=handle_ok and available, live_binding_verified=False,
                    release_allowed=False)

    @classmethod
    def replay_adc_dispatch(cls, logical, devices):
        """Five DAL entries in order. Each has an attached flag, reported count and optional hit."""
        registration = cls.replay_adc_registration(logical, handle_ok=True, lookup_status=0)
        if type(devices) is not tuple or len(devices) != 5:
            raise ValueError('invalid ADC directory')
        selected = None
        for index, entry in enumerate(devices):
            if type(entry) is not tuple or len(entry) != 3:
                raise ValueError('invalid ADC device')
            attached, count, hit = entry
            if (type(attached) is not bool or type(count) is not int or not 0 <= count <= 0xffffffff
                    or (hit is not None and (type(hit) is not int or not 0 <= hit <= 0xffffffff))):
                raise ValueError('invalid ADC lookup')
            if selected is None and attached and hit is not None:
                selected = (index, hit)
        # Firmware stops at the first success. A later matching board row cannot repair it.
        expected = ({46: 1, 55: 2, 56: 3}[logical], registration['physical_index'])
        in_range = selected is not None and selected[1] < devices[selected[0]][1]
        return dict(selected=selected, in_range=in_range, matches_board=in_range and selected == expected,
                    live_binding_verified=False, release_allowed=False)

    @staticmethod
    def replay_adc_queue(events):
        """Replay one ADC_WORK_LOOP with unique host tokens and a conservative timeout fence."""
        if type(events) is not tuple:
            raise ValueError('invalid ADC schedule')
        active = owner = pending = callback = None
        waiting, seen, timed_out = [], set(), set()
        trace = []
        for event in events:
            if type(event) is not tuple or len(event) != 2:
                raise ValueError('invalid ADC event')
            action, token = event
            if type(token) is not int or token < 0:
                raise ValueError('invalid ADC token')
            if action in ('enqueue', 'direct'):
                if token in seen:
                    raise ValueError('reused ADC token')
                if timed_out:
                    trace.append('quarantined')
                    continue
                if action == 'direct':
                    if owner is not None:
                        trace.append('busy')
                        continue
                    owner = token
                elif active is None:
                    active = token
                elif len(waiting) == 9:
                    trace.append('pool_full')
                    continue
                else:
                    waiting.append(token)
                seen.add(token)
            elif action == 'start' and token == active and pending is None:
                if owner is not None or timed_out:
                    trace.append('quarantined' if timed_out else 'busy')
                    continue
                owner = token
            elif action in ('finish', 'timeout') and token == owner:
                if action == 'timeout':
                    timed_out.add(token)
                owner = None
                if token == active:
                    pending = token
            elif action == 'callback' and token == pending and callback is None:
                # Event 256 with bit 5 and a non-null function calls inline.
                # The slot remains active until the callback returns via notify.
                callback = token
                if token in timed_out:
                    trace.append('callback_quarantined')
                    continue
            elif action == 'notify' and token == active and token == pending:
                callback = None
                # The firmware unlocks before notifying and only then recycles.
                active = waiting.pop(0) if waiting else None
                pending = None
                if token in timed_out:
                    trace.append('discarded')
                    continue
            else:
                raise ValueError('out-of-order ADC event')
            trace.append(action)
        return dict(trace=trace, active=active, waiting=waiting, owner=owner, callback=callback,
                    quarantined=bool(timed_out), release_allowed=False)

    @classmethod
    def replay_adc_conversion(cls, logical, devices, *, raw=None, fail_at=None):
        """Direct VADC path only. Offsets and lengths describe attempts, never bus transactions."""
        route = cls.replay_adc_dispatch(logical, devices)
        post = ('post_ready', 'post_mask', 'post_zero', 'post_trigger')
        stages = ('ready', 'setup', 'channel', 'trigger', 'completion', *post, 'read')
        if (fail_at is not None and fail_at not in stages and fail_at != 'timeout'
                or (raw is not None and (type(raw) is not int or not 0 <= raw <= 65535))
                or (fail_at is not None and fail_at not in post and raw is not None)):
            raise ValueError('invalid ADC conversion trace')
        result = dict(route, writes=[], diagnostic_passes=0, read_attempted=False, outcome='unresolved_route', candidate_ma=None,
                      read_only_verified=False, restoration_verified=False,
                      calibrated=False, shunt_verified=False, independent_protection_verified=False)
        if not route['matches_board']:
            return result
        writes = {'setup': (0x4f, 3), 'channel': (0x52, 5), 'trigger': (0xe5, 1),
                  'post_mask': (0x4b, 1), 'post_zero': (0x50, 1), 'post_trigger': (0xe5, 1)}
        for stage in stages:
            if stage in writes:
                result['writes'].append(writes[stage])
            if stage == 'completion' and fail_at == 'timeout':
                # Both the polling timeout and the outer conversion error path
                # request a diagnostic dump. Each may stop on its first read error.
                result.update(outcome='timeout', diagnostic_passes=2)
                return result
            if stage == 'read':
                result['read_attempted'] = True
            if stage == fail_at:
                # Polling ignores the post helper status. Model the subsequent read
                # but discard its code after any incomplete post sequence.
                if stage in post:
                    result['read_attempted'] = True
                result['diagnostic_passes'] = int(stage not in post)
                result['outcome'] = stage + '_failed'
                return result
        if raw is None or raw == 0x8000:
            result['diagnostic_passes'] = int(raw == 0x8000)
            result['outcome'] = 'missing_code' if raw is None else 'invalid_code'
            return result
        code = raw if raw < 0x8000 else raw - 0x10000
        if abs(code) > 28900:
            result['outcome'] = 'outside_modeled_range'
            return result
        curve = cls.replay_current_curve(logical, code)
        result.update(outcome='synthetic', candidate_ma=curve['candidate_ma'])
        return result

    @staticmethod
    def replay_adc_event(source, *, listener_flags=None):
        """Created events versus an externally supplied listener on the eligible alert path."""
        if listener_flags is not None and (type(listener_flags) is not int or not 0 <= listener_flags <= 255):
            raise ValueError('invalid ADC listener flags')
        if source == 'worker' and listener_flags is None:
            flags, callback, payload = 16, None, 0
        elif source == 'threshold':
            flags, callback, payload = 32, 0x1b280, 16
        else:
            raise ValueError('invalid ADC event source')
        return dict(flags=flags, callback=callback, forwarded_bytes=payload,
                    listener_may_reenter=callback is not None and
                    (listener_flags is None or bool(listener_flags & 32)),
                    listener_binding_verified=False, sample_verified=False, release_allowed=False)

    @staticmethod
    def replay_adc_listeners(events):
        """One enabled row and no busy slots. Events carry client, side, handle, threshold and physical status."""
        if type(events) is not tuple:
            raise ValueError('invalid ADC listener trace')
        slots = [None] * 3
        listeners = {}
        attempts = []
        statuses = []
        for event in events:
            if type(event) is not tuple or len(event) != 5:
                raise ValueError('invalid ADC listener event')
            client, direction, handle, threshold, status = event
            if (type(client) is not int or not 0 <= client <= 0xffffffff
                    or type(direction) is not int or direction not in (0, 1)
                    or type(status) is not int or not 0 <= status <= 0xffffffff
                    or (threshold is None and handle is not None)
                    or (threshold is not None and (type(threshold) is not int
                        or not -(1 << 31) <= threshold < (1 << 31)
                        or type(handle) is not int or not 0 < handle <= 0xffffffff))):
                raise ValueError('invalid ADC listener request')
            if client not in slots:
                if None not in slots:
                    statuses.append(10)
                    continue
                slots[slots.index(None)] = client
            # Removal clears this direction only. The client slot survives.
            key = (client, direction)
            if threshold is None:
                listeners.pop(key, None)
            else:
                listeners[key] = (handle, threshold)
            values = [value for (_, side), (_, value) in listeners.items() if side == direction]
            target = (min if direction else max)(values) if values else None
            attempts.append((direction, target))
            # State is published before physical programming. No rollback on error.
            statuses.append((0, 10, 11, 12, 2, 13)[status] if status <= 5 else status)
        return dict(slots=slots, listeners=listeners, attempts=attempts, statuses=statuses,
                    live_binding_verified=False, hardware_state_verified=False, release_allowed=False)

    @staticmethod
    def replay_adc_retirement(events):
        """One listener slot. Host tokens follow dispatches across detach and slot reuse."""
        if type(events) is not tuple:
            raise ValueError('invalid ADC lifecycle')
        generation = 0
        registered = False
        pending = {}
        returned = set()
        seen = set()
        outcomes = []
        for event in events:
            if type(event) is not tuple or len(event) != 2 or type(event[1]) is not int or event[1] < 0:
                raise ValueError('invalid ADC lifecycle event')
            action, token = event
            if action == 'attach' and not registered and token > generation:
                generation, registered = token, True
            elif action == 'dispatch' and registered and token not in seen:
                pending[token] = generation
                seen.add(token)
            elif action == 'detach' and registered and token == generation:
                registered = False
            elif action == 'return' and token in pending:
                # Notification return still precedes list lock acquisition,
                # request recycling or the remainder of listener iteration.
                source = pending.pop(token)
                returned.add(token)
                action = 'current' if registered and source == generation else 'discarded'
            elif action == 'cleanup' and token in returned:
                # Explicit host observation only, never inferred from detach.
                returned.remove(token)
            else:
                raise ValueError('out-of-order ADC lifecycle')
            outcomes.append(action)
        return dict(outcomes=outcomes, in_flight=len(pending), registered=registered,
                    awaiting_cleanup=len(returned), host_drained=not pending and not returned,
                    firmware_drain_verified=False, release_allowed=False)

    @classmethod
    def replay_physical_adc_detach(cls, events, *, client_refs, device_refs, driver_refs,
                                   driver_active, table=0x259a9c):
        """Valid physical handle, immediately after retiring the host listener."""
        if (any(type(n) is not int or not 1 <= n <= 0xffffffff
                for n in (client_refs, device_refs, driver_refs))
                or not client_refs <= device_refs <= driver_refs
                or type(driver_active) is not bool):
            raise ValueError('invalid physical ADC references')
        state = cls.replay_adc_retirement(events)
        if not events or events[-1][0] != 'detach':
            raise ValueError('listener must be retired first')
        # Both +12 methods and both driver release callbacks return zero
        # immediately. Neither provides a wait for an outstanding notification.
        callbacks = {0x259a9c: 0x6001c574, 0x259ae8: 0x6001d09c}
        if type(table) is not int or table not in callbacks:
            raise ValueError('unknown physical ADC table')
        return dict(state, method_offsets=[12, 4] if device_refs == 1 else [4],
                    driver_callback=callbacks[table] if driver_refs == 1 and driver_active else None,
                    remaining_refs=(client_refs-1, device_refs-1, driver_refs-1))

    @staticmethod
    def replay_qbg_scale(*, status, raw=None, prior_status=0):
        """Direct b17 callers seed 10 before reading the QBG scale for device 0."""
        if (any(type(v) is not int or not 0 <= v <= 65535 for v in (status, prior_status))
                or (status and raw is not None)
                or (not status and (type(raw) is not int or not 0 <= raw <= 255))):
            raise ValueError('invalid QBG scale result')
        return dict(scale_tenths={1: 20, 2: 25}.get(raw, 10), read_succeeded=status == 0,
                    merged_status=prior_status | status, usb_shunt_verified=False,
                    independent_protection_verified=False, release_allowed=False)

    @classmethod
    def replay_qbg_caller(cls, site, *, status, write_status, raw=None, prior_status=0, index=None):
        """Valid device and arguments, on the branch reaching the direct scale call."""
        targets = {0xec5c8: 0x2664, 0xece84: 0x2664, 0xfadfc: 0x4f6e}
        if (type(site) is not int or type(write_status) is not int or not 0 <= write_status <= 65535
                or (site != 0xfadfc and prior_status != 0)):
            raise ValueError('invalid QBG caller')
        if site in (0xf92a8, 0xfb760):
            if type(index) is not int or not 0 <= index <= 3:
                raise ValueError('invalid QBG index')
            target = 0x4f50 + index
        elif site in targets and index is None:
            target = targets[site]
        else:
            raise ValueError('invalid QBG site or index')
        result = cls.replay_qbg_scale(status=status, raw=raw, prior_status=prior_status)
        preserve = site in (0xec5c8, 0xfadfc)
        final = write_status | (result['merged_status'] if preserve else 0)
        return dict(result, write_target=target, write_status=write_status, returned_status=final,
                    scale_error_hidden=status != 0 and final == 0, hardware_write_verified=False)

    @staticmethod
    def replay_adc_destroy(*, pending, failures=()):
        """One fully allocated queue. Failure names denote returned errors, not blocked calls."""
        order = ('detach', 'physical_table', 'list_lock', 'log_lock', 'conversion_lock',
                 'request_pool', 'unlink', 'event', 'queues')
        if (type(pending) is not int or pending < 0 or type(failures) is not tuple
                or any(step not in order for step in failures) or len(set(failures)) != len(failures)):
            raise ValueError('invalid ADC destruction')
        # The caller records -1 but continues, including event destruction after unlink failure.
        return dict(attempts=order, status=-1 if failures else 0, unlink_failed='unlink' in failures,
                    list_handle_cleared=True, event_handle_cleared=True,
                    outstanding=pending, resume_at_risk=pending > 0,
                    firmware_drain_verified=False, release_allowed=False)

    @staticmethod
    def replay_spmi_unregister(entries, *, token, remove, dynamic, owner_ok, irq_capable):
        """One channel. Static lists can retain an empty slot after unregister."""
        if (type(entries) is not tuple or type(token) is not int or not 0 <= token <= 0xffffffff
                or type(remove) is not int or not 0 <= remove <= 255
                or any(type(x) is not bool for x in (dynamic, owner_ok, irq_capable))):
            raise ValueError('invalid SPMI unregister')
        remaining = []
        matched = False
        for entry in entries:
            if entry is None and not dynamic:
                remaining.append(None)
                continue
            if (type(entry) is not tuple or len(entry) != 2 or type(entry[0]) is not int
                    or not 0 <= entry[0] <= 65535 or type(entry[1]) is not int or not 1 <= entry[1] <= 255):
                raise ValueError('invalid SPMI registration')
            ident, mask = entry
            if ident == token:
                matched = True
                mask &= ~remove
            if mask:
                remaining.append((ident, mask))
            elif not dynamic:
                remaining.append(None)
        # Empty input jumps directly to the disable helper. A live peer suppresses it.
        disable = not any(remaining)
        eligible = disable and owner_ok and irq_capable
        status = (0 if eligible else 4) if disable else (0 if matched else 29)
        return dict(records=remaining, disable_attempted=disable, clear_bit_zero=eligible,
                    status=status, hardware_mask_verified=False, callbacks_drained=False,
                    release_allowed=False)

    @staticmethod
    def replay_spmi_client(slots, *, detach, remove=255):
        """Up to eight matching client slots, each paired with a synthetic unregister result."""
        if (type(slots) is not tuple or len(slots) > 8 or type(detach) is not bool
                or type(remove) is not int or not 0 <= remove <= 255 or (detach and remove != 255)):
            raise ValueError('invalid SPMI client')
        for slot in slots:
            if (type(slot) is not tuple or len(slot) != 2 or type(slot[0]) is not int
                    or not 1 <= slot[0] <= 255 or type(slot[1]) is not int or not 0 <= slot[1] <= 255):
                raise ValueError('invalid SPMI client slot')
        masks = [mask for mask, _ in slots]
        attempts = []
        status = 0 if detach else -1
        for index, (mask, result) in enumerate(slots):
            requested = 255 if detach else mask & remove
            if not requested:
                continue
            attempts.append((index, requested, result))
            if detach:
                continue
            status = result
            if status:
                break
            masks[index] &= ~requested
        return dict(attempts=attempts, remaining=None if detach else masks, status=status,
                    drop_reference=detach, hardware_mask_verified=False, release_allowed=False)

    @staticmethod
    def replay_qrd_publication(*, flags, target, exchange_matches=True):
        """Ordered writer snapshots for type 1 registration and attempted removal."""
        if (type(exchange_matches) is not bool or type(flags) is not int or not 0 <= flags <= 15 or not flags & 1
                or type(target) is not int or not 0 <= target <= 0xffffffff):
            raise ValueError('invalid QRD descriptor')
        # Start with an empty descriptor. This models source order, not visibility on other cores.
        snapshots = []
        def record(phase, occupied, value, kind, bits):
            snapshots.append(dict(phase=phase, occupied=occupied, target=value, kind=kind, flags=bits,
                                  dispatch_candidate=occupied and kind == 1 and bits & 5 == 5))
        record('claim', True, 0, 0, flags)
        record('target', True, target, 0, flags)
        record('type', True, target, 1, flags)
        record('enable', True, target, 1, flags | 4)
        record('exchange', False, target, 1, flags | 4)
        if exchange_matches:
            record('disable', False, target, 1, flags & ~4)
            record('clear', False, 0, 0, flags & ~4)
        return dict(snapshots=snapshots, removal_status=0 if exchange_matches else 20,
                    reader_sync_verified=False, release_allowed=False)

    @staticmethod
    def replay_adc_worker(signals, returns, *, before_clear=0, after_clear=0):
        """One wait result followed by completed callbacks on the generic work loop."""
        if (any(type(v) is not int or not 0 <= v <= 3 for v in (signals, before_clear, after_clear))
                or not signals or type(returns) is not tuple
                or any(type(v) is not int or not -(1 << 31) <= v < 1 << 31 for v in returns)):
            raise ValueError('invalid ADC worker snapshot')
        stop = bool(signals & 2)
        if returns and (signals != 1 or 1 in returns[:-1]):
            raise ValueError('callback outside ADC work drain')
        exit_path = stop or bool(returns and returns[-1] == 1)
        # 17f104 saves the wait snapshot in r18 and clears both bits. The newly
        # returned pre-clear word from 6728 is not used for the stop test.
        return dict(callback_count=len(returns), stop_selected=stop,
                    late_stop_cleared=bool(before_clear & 2) and not stop,
                    next_bits=after_clear,
                    exit_path=exit_path, thread_id_store=-1 if exit_path else None,
                    queue_empty_verified=False, join_verified=False, release_allowed=False)

    @classmethod
    def replay_spmi_retry(cls, *, token, mask, dynamic, attempts):
        """Explicit full removal, with fixed channel and no intervening registration."""
        if (type(token) is not int or not 0 <= token <= 65535 or type(mask) is not int
                or not 1 <= mask <= 255 or type(dynamic) is not bool
                or type(attempts) is not tuple or not attempts):
            raise ValueError('invalid SPMI retry')
        records = [(token, mask)]
        local = mask
        history = []
        for gates in attempts:
            if not local or type(gates) is not tuple or len(gates) != 2:
                raise ValueError('invalid SPMI retry order')
            # Inactive retained records have no callback and cannot keep the channel active.
            result = cls.replay_spmi_unregister(tuple(records),
                                                token=token, remove=local, dynamic=dynamic,
                                                owner_ok=gates[0], irq_capable=gates[1])
            records = result['records']
            client = cls.replay_spmi_client(((local, result['status']),), detach=False)
            local = client['remaining'][0]
            history.append(dict(status=client['status'], client_mask=local,
                                records=records, clear_requested=result['clear_bit_zero']))
        return dict(history=history, automatic_retry_verified=False,
                    hardware_mask_verified=False, release_allowed=False)

    @classmethod
    def replay_qrd_reuse(cls, *, old_target, new_target, claim_after):
        """Two synthetic type 1 writers, assuming the lookup and tag checks succeed."""
        old = cls.replay_qrd_publication(flags=1, target=old_target)['snapshots']
        new = cls.replay_qrd_publication(flags=1, target=new_target)['snapshots']
        if claim_after not in ('enable', 'exchange', 'disable', 'clear'):
            raise ValueError('invalid QRD reuse point')
        index = next(i for i, row in enumerate(old) if row['phase'] == claim_after)
        occupied = old[index]['occupied']
        # Run the new registration to completion before the old remover resumes.
        # Neither the bitmap operation nor the trailing descriptor clears check the owner.
        final = dict(old[-1] if occupied else next(row for row in new if row['phase'] == 'enable'))
        if not occupied:
            for row in old[index+1:]:
                if row['phase'] == 'disable':
                    final['flags'] &= ~4
                elif row['phase'] == 'clear':
                    final.update(target=0, kind=0)
        return dict(claim_status=51 if occupied else 0, occupied=final['occupied'],
                    flags=final['flags'], target=final['target'], kind=final['kind'],
                    overwritten=not occupied and final['kind'] == 0,
                    overlap_verified=False, release_allowed=False)

    @classmethod
    def replay_qbg_request(cls, model, *, value, status, write_status, raw=None):
        """Device 7, initialized main table, successful dispatch through slot 60."""
        if (type(model) is not int or model not in (50, 71)
                or type(value) is not int or not -(1 << 31) <= value < 1 << 31):
            raise ValueError('invalid QBG request')
        site = 0xec5c8 if model == 50 else 0xece84
        result = cls.replay_qbg_caller(site, status=status, write_status=write_status, raw=raw)
        return dict(result, site=site, operation='PmSchgChgr_SetDigIterm',
                    argument_word=(-value) & 0xffffffff,
                    wrapper_status=512 if result['returned_status'] else 0,
                    model_binding_verified=False)

    @staticmethod
    def replay_qbg_binding(events):
        """One valid device index. Preserve unknown scale across partial writes."""
        if type(events) is not tuple:
            raise ValueError('invalid QBG binding trace')
        bound = scale = source = None
        for model in events:
            if model is None and bound is not None:
                bound = None
            elif type(model) is int and model in (50, 71, 76, 89) and bound is None:
                bound = model
                if model in (50, 71):
                    scale = 41522 if model == 50 else 34601
                    source = model
            else:
                raise ValueError('invalid QBG binding transition')
        return dict(model=bound, scale_word=scale, written_by=source,
                    scale_initialized=bound is not None and bound == source,
                    input_shunt_verified=False, release_allowed=False)

    @staticmethod
    def replay_charger_batch(snapshot, *, arrived_before_clear=0, arrived_after_clear=0):
        """One ChargerThread wake with successful event handlers, before state filtering."""
        if any(type(x) is not int or not 0 <= x <= 0xffffffff
               for x in (snapshot, arrived_before_clear, arrived_after_clear)):
            raise ValueError('invalid charger event word')
        # The signal clear uses the wait result, while dispatch masks to the low 25 bits.
        stop = bool(snapshot & 1)
        batch = snapshot & 0x1ffffff
        order = [] if stop else [i for i in range(25) if batch & (1 << i)]
        return dict(events=order, stop_selected=stop, coalesced=snapshot & arrived_before_clear,
                    remaining=(arrived_before_clear & ~snapshot) | arrived_after_clear,
                    event8_dispatched=8 in order, cross_thread_exclusion_verified=False,
                    release_allowed=False)

    @staticmethod
    def replay_adc_join(worker_id, state, *, exit_status=None):
        """Synthetic trap 103 operation 19, following one target through exit."""
        errors = {'missing': 30, 'claimed': 30, 'self': 4, 'foreign': 13,
                  'occupied': 4, 'ineligible': 4}
        if (type(worker_id) is not int or not -1 <= worker_id < 0xffffffff
                or type(state) is not str or state not in (*errors, 'skipped', 'terminal', 'running')
                or (worker_id == -1) != (state == 'skipped')
                or (exit_status is not None and (state not in ('terminal', 'running')
                    or type(exit_status) is not int or not -(1 << 31) <= exit_status < 1 << 31))
                or (state == 'terminal' and exit_status is None)):
            raise ValueError('invalid ADC join snapshot')
        waiting = state == 'running' and exit_status is None
        return dict(trap_requested=worker_id != -1, waiter_installed=state == 'running',
                    waiting=waiting, error=errors.get(state), exit_status=exit_status,
                    queue_empty_verified=False, release_allowed=False)

    @classmethod
    def replay_adc_worker_destroy(cls, worker_id, state, *, header, queued, child, buffer,
                           exit_status=None):
        """Generic type 4 destructor, assuming nested cleanup calls return."""
        if (type(header) is not int or not 0 <= header <= 0xffffffff or header & 15 != 4
                or type(queued) is not int or queued < 0
                or type(child) is not bool or type(buffer) is not bool):
            raise ValueError('invalid ADC destructor snapshot')
        join = cls.replay_adc_join(worker_id, state, exit_status=exit_status)
        steps = ['signal_stop']
        if join['trap_requested']:
            steps.append('join')
        if not join['waiting']:
            steps.extend(('unlink_queue', 'reset_signal'))
            if child:
                steps.append('destroy_child')
            if buffer:
                steps.append('free_buffer')
            steps.append('free_object' if header & 0x80000000 else 'zero_56_bytes')
        return dict(steps=steps, join_error=join['error'],
                    detached=0 if join['waiting'] else queued,
                    destructor_status=None if join['waiting'] else 0,
                    callbacks_drained_verified=False, release_allowed=False)

    @staticmethod
    def _icl_address(model):
        if model in (32, 41, 46):
            return 0x1370
        if model in (50, 71, 76, 89):
            return 0x2952
        return None

    @staticmethod
    def replay_adc_driver_method(slot, *, selector, driver_refs, init_latched):
        """One valid client, active driver and successful method body if invoked."""
        if (type(slot) is not int or slot not in (4, 8, 12)
                or type(selector) is not int or not 0 <= selector <= 0xffffffff
                or type(driver_refs) is not int or not 1 <= driver_refs <= 0xffffffff
                or type(init_latched) is not bool):
            raise ValueError('invalid ADC dispatch')
        target = None
        if selector == 3:
            if slot == 4:
                driver_refs -= 1
                if not driver_refs:
                    target = 0x1ab40
            elif slot == 8 and not init_latched:
                target = 0x1ab44
                init_latched = True
            elif slot == 12:
                target = 0x1b41c
        return dict(target=target, driver_refs=driver_refs, init_latched=init_latched,
                    remove_attempted=target == 0x1b41c, worker_destroy_verified=False,
                    release_allowed=False)

    @classmethod
    def replay_adc_client_close(cls, *, device_refs, driver_refs, pending=0, failures=(),
                                init_error=None, init_ref_released=False):
        """Counts at close, or before virtual +8 on first-init failure.

        Assume nested locks and detach return. An early failure can leave +216
        unset, so even returning from detach is conditional.
        """
        if (type(device_refs) is not int or type(driver_refs) is not int
                or not 1 <= device_refs <= driver_refs <= 0xffffffff
                or type(pending) is not int or pending < 0 or type(failures) is not tuple
                or (device_refs != 1 and failures) or type(init_ref_released) is not bool
                or (init_error is None and init_ref_released)
                or (init_error is not None and (pending or failures or driver_refs == 0xffffffff))
                or (init_error is not None and (device_refs != 1 or type(init_error) is not int
                    or not -(1 << 31) <= init_error < 1 << 31 or init_error == 0))):
            raise ValueError('invalid ADC close trace')
        # 0x1ab54 takes a device and driver reference before allocating queues.
        # Only model a balancing release when explicitly supplied by the trace.
        if init_error is not None and not init_ref_released:
            device_refs += 1
            driver_refs += 1
        methods = []
        removal = None
        if device_refs == 1:
            methods.append(12)
            # Fully allocated queue only. Failed initialization may leave a
            # partial queue, so do not invent a cleanup result for rollback.
            if init_error is None:
                removal = cls.replay_adc_destroy(pending=pending, failures=failures)
        methods.append(4)
        detach = cls.replay_adc_driver_method(4, selector=3, driver_refs=driver_refs,
                                             init_latched=init_error is None)
        return dict(methods=methods, removal=removal, refs_at_close=(device_refs, driver_refs),
                    next_attach_would_init=device_refs == 1 if init_error is not None else None,
                    driver_callback=detach['target'],
                    remaining_refs=(device_refs-1, detach['driver_refs']),
                    close_status=0, attach_error=init_error, nested_lock=init_error is not None,
                    callback_drain_verified=False, release_allowed=False)

    @staticmethod
    def replay_adc_ownership(*, failure=None, callback_return=None):
        """One heap-backed ADC work loop. Stop at the selected returned failure."""
        if (failure not in (None, 'worker', 'sync', 'stack', 'start', 'event', 'bind')
                or callback_return not in (None, 'before_unlink', 'after_unlink',
                                           'after_event', 'after_queues')
                or (failure is not None and callback_return is not None)):
            raise ValueError('invalid ADC creation snapshot')
        # The worker pointer at queue +44 and the stack at worker +44
        # belong to different objects. The event only borrows the worker.
        resources = {'worker': 56, 'sync': 32, 'stack': 8192, 'event': 80}
        owned = {}
        cleanup = []
        published = False
        for step in ('worker', 'sync', 'stack', 'start', 'event', 'bind'):
            if step == failure:
                if not published:
                    if step == 'start':
                        cleanup.append('reset_signal')
                    for name in ('stack', 'sync', 'worker'):
                        if name in owned:
                            cleanup.append(name)
                            del owned[name]
                break
            if step == 'start':
                published = True
            elif step in resources:
                owned[step] = resources[step]
        if failure is None:
            # Slot +12, selector 3. Successful explicit unlink clears event +16.
            # Event destruction retries unlink without a worker and ignores its result.
            cleanup.extend(('unlink', 'event', 'queues'))
            del owned['event']
        # A dequeued callback is outside the work-list lock. The instruction
        # packet at +0x17f178 reads the old node +12 (event +28) on return.
        event_at_risk = callback_return in ('after_event', 'after_queues')
        return dict(remaining_at_return=owned, cleanup=cleanup, worker_published=published,
                    device_remove_called=failure is None, worker_destroy_called=False,
                    callback_event_at_risk=event_at_risk,
                    callback_queue_at_risk=callback_return == 'after_queues',
                    callback_drain_verified=False, release_allowed=False)

    @classmethod
    def replay_adc_rollback(cls, *, slots, client, events, init_error, init_ref_released=False):
        """First virtual attach, with a usable +216 lock and valid channel storage.

        Tokens model notifications already dispatched outside the lock. The
        listener generation and firmware client identifier are separate.
        """
        if (type(slots) is not tuple or len(slots) != 3 or type(client) is not int
                or not 0 <= client <= 0xffffffff or init_error is None
                or any(x is not None and (type(x) is not int or not 0 <= x <= 0xffffffff)
                       for x in slots)):
            raise ValueError('invalid ADC rollback')
        life = cls.replay_adc_retirement(events)
        if life['registered'] or life['outcomes'].count('detach') != 1:
            raise ValueError('expected one retired listener')
        close = cls.replay_adc_client_close(device_refs=1, driver_refs=1,
                                            init_error=init_error,
                                            init_ref_released=init_ref_released)
        # If +12 ran it may already have freed the lock and channel table.
        # Do not walk them or infer that +4 completed.
        if 12 in close['methods']:
            return dict(methods=close['methods'], remaining_refs=None, slot=None,
                        slot_action='unknown', callback=life, release_allowed=False)
        # 0x1bdc8 can claim an unused slot even on detach. 0x1c0dc
        # immediately disables it before recomputing remaining thresholds.
        if client in slots:
            slot, action = slots.index(client), 'retire'
        elif None in slots:
            slot, action = slots.index(None), 'claim_then_retire'
        else:
            slot, action = None, 'full'
        return dict(methods=close['methods'], remaining_refs=close['remaining_refs'],
                    slot=slot, slot_action=action, callback=life, release_allowed=False)

    @staticmethod
    def replay_iwls_vote(previous, candidate, *, bound=True, write_status=None):
        """Four-node configuration, resolved node 1, direct path (r4=0).

        Assume successful registration and returning diagnostics. The status
        is from the shared object's setter, never a measured current.
        """
        if (any(type(x) is not int or not 0 <= x <= 0xffffffff for x in (previous, candidate))
                or type(bound) is not bool):
            raise ValueError('invalid wireless vote')
        changed = previous != candidate
        attempt = changed and bound
        if ((attempt and (type(write_status) is not int or not 0 <= write_status <= 65535))
                or (not attempt and write_status is not None)):
            raise ValueError('inconsistent wireless setter result')
        code = None
        if attempt:
            # 0x1ed1ac truncates the signed quotient before range limiting.
            signed = candidate if candidate < 1 << 31 else candidate - (1 << 32)
            quotient = (abs(signed) // 50) * (-1 if signed < 0 else 1)
            code = min(quotient & 255, 100)
        # +284 is set before dispatch. 0x5e670 returns zero even on error,
        # bypassing both the second callback and the error snapshot restore.
        return dict(published=candidate, callbacks=int(changed),
                    setter_status=(write_status if bound else 514) if changed else None,
                    callback_status=0 if changed else None,
                    descriptor_argument=0x2a52 if attempt else None, code=code,
                    feedback_verified=False, independent_protection_verified=False,
                    release_allowed=False)

    @staticmethod
    def replay_aicl_sequence(selector, *, control, statuses, result, result_status=0,
                             observed_length=3):
        """Synthetic alternate PMIC methods, assuming the trigger write returns success.

        Each successful poll supplies the full byte at 0x2c06. None models a
        failed read. The local bytes include any unfilled buffer tail. The
        observed length comes from the harness, never from an inferred ABI.
        No ordering between the status bit and result latch is established.
        """
        if (type(selector) is not int or not 0 <= selector <= 2
                or type(control) is not int or not 0 <= control <= 255
                or type(statuses) is not tuple or not statuses
                or any(x is not None and (type(x) is not int or not 0 <= x <= 255)
                       for x in statuses)
                or type(result) is not bytes or len(result) != 3
                or type(observed_length) is not int or not 0 <= observed_length <= 3
                or type(result_status) is not int or not 0 <= result_status <= 65535):
            raise ValueError('invalid alternate AICL trace')
        # +56 replaces all three selector bits. +64 tests only bit zero.
        bits = tuple(None if x is None else x & 1 for x in statuses)
        edge = any(pair == (0, 1) for pair in zip(bits, bits[1:]))
        local = tuple(x * 50 for x in result)
        return dict(control_word=(control & 0xf8) | (1 << selector), bits=bits,
                    observed_rise=edge, local_words=local,
                    decoded_words=local if not result_status and observed_length == 3 else None,
                    reset_verified=False, freshness_verified=False,
                    independent_protection_verified=False, release_allowed=False)

    @classmethod
    def replay_adc_fallback(cls, events, *, service, allocated=False, remote=None, close=None):
        """Host trace after -82. Remote is the signed result of operation 133.

        Only the successful path publishes the 20-byte proxy. Closing it is
        independent of returning from callbacks that still need parent storage.
        """
        if (type(service) is not int or not -(1 << 31) <= service < (1 << 31)
                or type(allocated) is not bool or (allocated and service <= 0)
                or allocated != (remote is not None)
                or any(v is not None and (type(v) is not int or not -(1 << 31) <= v < (1 << 31))
                       for v in (remote, close))):
            raise ValueError('invalid ADC fallback')
        published = allocated and remote >= 0
        if close is not None and not published:
            raise ValueError('unpublished ADC proxy')
        state = cls.replay_adc_retirement(events)
        # 0xbbb8 returns the inner status, but 0xb794 sets the outer return
        # register to zero before calling it. Neither is a notification fence.
        return dict(state, attach_status=0 if published else remote if allocated else -1,
                    published=published, proxy_live=published and close is None,
                    free_called=allocated and (not published or close is not None),
                    inner_close=close, outer_close=0 if close is not None else None,
                    remote_release_verified=False)

    @classmethod
    def replay_adc_service(cls, events, *, registration, service, remote, close, release=None):
        """Server and client observations are separate. A close can precede release.

        release is a synthetic (reference count, +12 status or None, +4 status)
        for an ordinary non-null local device, observed in the server callback.
        """
        if type(registration) is not int or not -(1 << 31) <= registration < (1 << 31):
            raise ValueError('invalid DAL registration result')
        state = cls.replay_adc_fallback(events, service=service, allocated=remote is not None,
                                        remote=remote, close=close)
        if release is not None:
            if (not state['published'] or close is None or type(release) is not tuple
                    or len(release) != 3 or type(release[0]) is not int
                    or not 1 <= release[0] <= 0xffffffff
                    or (release[0] == 1) != (release[1] is not None)
                    or type(release[2]) is not int
                    or any(x is not None and (type(x) is not int or not -(1 << 31) <= x < 1 << 31)
                           for x in release[1:])):
                raise ValueError('invalid DAL release callback')
        # b9 +0x45330 replaces method results with zero. The registration
        # result cannot establish which service answered a later open.
        return dict(state, registration_status=0 if registration == 0 else -1,
                    release_observed=release is not None, method_results=release and release[1:],
                    server_status=0 if release is not None else None)

    @classmethod
    def replay_aicl_transfer(cls, selector, *, control, statuses, before, samples, buffer,
                             fallback_bit=None):
        """Alternate three-byte result via the local DAL +36 read implementation."""
        bus = cls.replay_adsp_spmi_chunk(before, samples, fallback_bit=fallback_bit)
        # 0x220b8 clears the count, then advances by min(remaining, 8) only
        # after copying. A three-byte read cannot span a second chunk.
        count = 3 if bus['data_copy_path'] else 0
        result = cls.replay_aicl_sequence(selector, control=control, statuses=statuses,
                                          result=buffer, observed_length=count,
                                          result_status=0 if bus['status_code'] == 0 else 514)
        return dict(result, copied_bytes=count, bus=bus)

    @staticmethod
    def replay_aicl_binding(site, *, config, secondary, captured, current, cleanup=None):
        """Compare harness identities (address, allocation generation) across cleanup."""
        sources = {0x1a1a04: 0, 0x1a1f24: 0, 0x1a33fc: 0, 0x1a48b4: 0, 0x1b1f64: 1,
                   0x1b514c: 2, 0x1b552c: 2, 0x1b8148: 2, 0x1b9e6c: 3,
                   0x1c3370: 4, 0x1c5ce4: 5, 0x1c889c: 6}
        if (type(site) is not int or site not in sources or type(config) is not int
                or not 0 <= config <= 65535 or type(secondary) is not bool):
            raise ValueError('invalid AICL binding')
        for identity in (captured, current):
            if identity is not None and (type(identity) is not tuple or len(identity) != 2
                    or any(type(x) is not int or not 0 < x <= 0xffffffff for x in identity)):
                raise ValueError('invalid AICL object')
        if cleanup is not None and (type(cleanup) is not int or cleanup not in (0x35e94, 0x55470)):
            raise ValueError('invalid AICL teardown site')
        source = sources[site]
        selector = config & 15
        if source in (2, 3):
            selector = 1
        elif source == 0 and not secondary:
            selector = 0
        slot = 0 if selector < 2 else 1 if selector == 2 else None
        # Both cleanup paths free the two backing slots. Never carry a
        # previously captured cell across cleanup, even if a tag is replayed.
        retired = cleanup is not None
        same = not retired and slot is not None and captured is not None and captured == current
        # Distances from observed one-word clears to the seven saved cells.
        # No corresponding site is established for the fourth source.
        gap = (12, 8, 4, None, 8, 4, 12)[source]
        return dict(source=source, selector=selector, slot=slot, adjacent_clear_gap=gap,
                    skipped=source == 0 and selector == 3,
                    same_binding=same, retired=retired, cache_clear_verified=False,
                    freshness_verified=False, release_allowed=False)

    @staticmethod
    def replay_dc_wake(snapshot, *, arrived=0):
        """One successful ADSP wait. Inject signals between observation and clear."""
        if (any(type(x) is not int or not 0 <= x <= 0xffffffff for x in (snapshot, arrived))
                or not snapshot & 0x15):
            raise ValueError('invalid GLINK wait snapshot')
        # +0x3514 returns the observed word. +0x6728 clears every returned
        # bit before the worker's exact comparisons. A repeated bit coalesces.
        dispatch = snapshot == 1
        stop = snapshot == 16
        return dict(dispatch=dispatch, stop_branch=stop, remaining=arrived & ~snapshot,
                    stop_cleared_without_exit=bool(snapshot & 16) and not stop,
                    join_verified=False, release_allowed=False)

    @staticmethod
    def replay_dal_put(word, *, replacement=None):
        """b15 +0x7778 on a live server proxy. Model one failed atomic comparison.

        The DAL object's own references and the QDI tag at proxy +4 are distinct.
        No assumption is made that this path runs for each client close.
        """
        def valid(x):
            return type(x) is int and 0x510000 <= x <= 0x51ffff

        if not valid(word) or (replacement is not None and
                               (not valid(replacement) or word >= 0x51fffe)):
            raise ValueError('invalid QDI reference trace')
        current = word if replacement is None else replacement
        # Initialization sentinel and permanent reference bypass the decrement.
        if current == 0x51fffe:
            result, after = -1, current
        elif current == 0x51ffff:
            result, after = 0, current
        elif current == 0x510000:
            result, after = 1, 0
        else:
            result, after = 0, current - 1
        return dict(result=result, after=after, release_slot=8 if result == 1 else None,
                    remote_release_verified=False, release_allowed=False)

    @classmethod
    def replay_dal_close81(cls, handle, *, group_limit, slot_limit, word, replacement=None):
        """Conditional on delegation to b9 +0xdf5c, with an injected slot snapshot.

        The comparison at +0xef98 retries from a new slot load. The optional
        replacement here models a change of the proxy tag after slot removal.
        """
        if any(type(x) is not int or not 0 <= x <= 0xffffffff for x in (handle, group_limit, slot_limit)):
            raise ValueError('invalid DAL handle table')
        group, slot = (handle >> 16) & 255, handle & 65535
        valid = group <= group_limit and slot <= slot_limit
        if (not valid and word is not None) or (word is None and replacement is not None):
            raise ValueError('unreachable DAL proxy')
        removed = valid and word is not None
        put = cls.replay_dal_put(word, replacement=replacement) if removed else None
        # On last put the callback runs after clearing the slot and the
        # common handler returns zero regardless of the callback result.
        return dict(group=group, slot=slot, removed=removed, put=put,
                    calls_release=removed and put['release_slot'] == 8,
                    status=min(0, put['result']) if removed else -1,
                    remote_release_verified=False, release_allowed=False)

    @classmethod
    def replay_dal_borrows(cls, events):
        """One ordinary proxy, one handle, successful temporary gets only.

        Serialize at the successful compare/exchange, not at the earlier load.
        Tokens are unique per borrow. No assumption about device-side refs.
        """
        if type(events) is not tuple:
            raise ValueError('invalid proxy history')
        word, attached, released_by = 0x510000, True, None
        active, seen = set(), set()
        for event in events:
            if (type(event) is not tuple or len(event) != 2 or type(event[1]) is not int
                    or event[1] < 0 or released_by is not None):
                raise ValueError('invalid proxy event')
            op, token = event
            if op == 'get' and attached and token > 0 and token not in seen and word < 0x51fffd:
                # b15 +0x5ef8 retries from +0x5ea0 on a changed count.
                word += 1
                active.add(token)
                seen.add(token)
                continue
            if op == 'close' and token == 0 and attached:
                attached = False
            elif op == 'put' and token in active:
                active.remove(token)
            else:
                raise ValueError('unmatched proxy reference')
            put = cls.replay_dal_put(word)
            word = put['after']
            if put['release_slot'] == 8:
                released_by = event
        return dict(attached=attached, active=tuple(sorted(active)), word=word,
                    released_by=released_by, callbacks_drained=False, release_allowed=False)

    @staticmethod
    def replay_rx_update(*, status, written):
        """Injected function 106 result on the active +0x84154 work path."""
        if (type(status) is not int or not -(1 << 31) <= status < (1 << 31)
                or written is not None and (type(written) is not int
                                           or not -(1 << 31) <= written < (1 << 31))):
            raise ValueError('invalid wireless RX update')
        # +0x841d8 stores the local even on the negative-status logging path.
        return dict(field=0x3a8 + 5572, value=0 if written is None else written,
                    initialized_only=written is None, read_ok=status >= 0 and written is not None,
                    fresh=False, independent_protection_verified=False, release_allowed=False)

    @staticmethod
    def replay_wireless_input(state, *, status, output, fallback):
        """Injected signed results at the three normal wireless current callers."""
        if (state not in ('epp', 'epp_plus', 'quiet')
                or any(type(x) is not int or not -(1 << 31) <= x < (1 << 31)
                       for x in (status, output, fallback))):
            raise ValueError('invalid wireless input result')
        # The getter can already reflect a shared completion or a virtual sum.
        return dict(function=237, opcode=52, property=3, value=fallback if status < 0 else output,
                    source='field_6508' if status < 0 else 'getter',
                    used_input_result=status >= 0,
                    fresh=False, independent_protection_verified=False, release_allowed=False)

    @staticmethod
    def replay_debug_read(status, stored):
        """Model b17 +0x102c80. None means the helper left the output untouched."""
        if (type(status) is not int or not 0 <= status <= 65535
                or (stored is not None and (type(stored) is not int or not 0 <= stored <= 255))):
            raise ValueError('invalid PMIC read trace')
        return dict(returned=0 if stored is None else stored, helper_status=status,
                    status_forwarded=False, hardware_trip_verified=False, release_allowed=False)

    @staticmethod
    def replay_debug_cache(request_mode, return_mode, write_status):
        """Host proc read. A completed GLINK call need not refresh the selected cache."""
        if (any(type(v) is not int for v in (request_mode, return_mode, write_status))
                or not 0 <= request_mode <= 255 or not 0 <= return_mode <= 255
                or not -(1 << 31) <= write_status < 1 << 31):
            raise ValueError('invalid debug cache trace')
        requested = 22 if request_mode == 1 else 27
        # Both the direct and printk paths converge at +0x1cb01c.
        selected = 22 if return_mode else 27
        return dict(requested=requested, formatted_from=selected,
                    mismatched=selected != requested, write_failed=write_status != 0,
                    fresh_verified=False, hardware_trip_verified=False, release_allowed=False)

    @staticmethod
    def replay_usb_debug_reply(cache, packet, *, prior_error=False):
        """Normal USB array only. Model one callback during a shared wait.

        The packet has no host generation tag. Even an update to property 27
        cannot establish that this request selected the sampled register.
        """
        if (type(cache) is not tuple or len(cache) != 76 or type(packet) is not bytes
                or len(packet) < 12 or type(prior_error) is not bool
                or any(type(v) is not int or not 0 <= v <= 0xffffffff for v in cache)):
            raise ValueError('invalid USB debug callback')
        opcode = int.from_bytes(packet[8:12], 'little')
        if opcode not in (50, 51):
            raise ValueError('not a USB callback')
        updated = None
        completed = error = prior_error
        if len(packet) == 24:
            index = int.from_bytes(packet[12:16], 'little')
            if any(packet[20:24]):
                error = completed = True
            elif opcode == 51:
                completed = True
            elif index < len(cache):
                updated, completed = index, True
                value = int.from_bytes(packet[16:20], 'little')
                cache = cache[:index] + (value,) + cache[index+1:]
        return dict(cache=cache, updated=updated, completed=completed, error=error,
                    formatted_word=cache[27], fresh_verified=False,
                    hardware_trip_verified=False, release_allowed=False)

    @staticmethod
    def replay_glink_ack(word, channel, state):
        """Decode a ring command after channel lookup on the selected transport."""
        if (type(word) is not int or not 0 <= word <= 0xffffffff
                or type(channel) is not int or not 0 <= channel <= 0xffff
                or type(state) is not int or state < 0):
            raise ValueError('invalid GLINK acknowledgement')
        matched = (word & 0xffff) == 11 and word >> 16 == channel
        return dict(matched=matched, abort_candidate=matched and state == 4,
                    drain_verified=False, release_allowed=False)

    @staticmethod
    def replay_glink_ids(limit, events):
        """New local channels on one transport, starting at cursor 1.

        Host tokens label channel lifetimes. An ACK carries only the wire ID.
        State-4 ACK clears the ID without proving a drain.
        """
        if type(limit) is not int or not 2 <= limit <= 65536 or type(events) is not tuple:
            raise ValueError('invalid GLINK ID range')
        cursor = 1
        ids, live, closing = {}, {}, set()
        aliases, misses, unexpected = [], [], []
        for event in events:
            if unexpected:
                raise ValueError('unresolved GLINK state handler')
            if (type(event) is not tuple or len(event) != 2
                    or type(event[1]) is not int or event[1] < 0):
                raise ValueError('invalid GLINK ID event')
            action, token = event
            if action == 'open' and token not in ids:
                # +24 is exclusive. On collision restart the scan at the head.
                if len(live) == limit - 1:
                    raise ValueError('no free GLINK ID in modeled range')
                while cursor in live:
                    cursor = 1 if cursor + 1 == limit else cursor + 1
                ids[token] = cursor
                live[cursor] = token
                cursor = 1 if cursor + 1 == limit else cursor + 1
            elif (action == 'close' and token in ids and live.get(ids[token]) == token
                  and token not in closing):
                closing.add(token)
            elif action == 'ack' and token in ids:
                channel = ids[token]
                target = live.get(channel)
                if target is None:
                    misses.append(token)
                    continue
                if target not in closing:
                    # 0x8ff10 calls an unresolved handler. Stop here.
                    unexpected.append((token, target))
                    continue
                if target != token:
                    aliases.append((token, target))
                closing.remove(target)
                del live[channel]
            else:
                raise ValueError('out-of-order GLINK ID event')
        return dict(assignments=tuple(ids.items()), live=tuple(sorted(live.items())),
                    aliases=tuple(aliases), ignored=tuple(misses),
                    state_errors=tuple(unexpected), release_allowed=False)

    @staticmethod
    def replay_glink_redelivery(events):
        """One RX record, with host generations for repeated delivery of its pointer."""
        if type(events) is not tuple:
            raise ValueError('invalid GLINK delivery trace')
        current = 0
        phase = 'posted'
        stopping = False
        queued, recycled, displaced = [], [], []
        pending, discarded = [], []
        drained = False
        for event in events:
            if (type(event) is not tuple or len(event) != 2 or type(event[1]) is not int):
                raise ValueError('invalid GLINK delivery event')
            action, generation = event
            if action == 'stop' and generation == 0 and not stopping:
                stopping = True
            elif action == 'receive' and phase == 'posted' and generation == current + 1:
                current = generation
                phase = 'linked'
            elif action == 'notify' and phase == 'linked' and generation == current:
                # +12 present. The outer helper returns 1 even when +274
                # diverts the notification into the recycler.
                if stopping:
                    recycled.append(current)
                    phase = 'suppressed'
                else:
                    queued.append(current)
                    pending.append(current)
                    phase = 'notified'
            elif action == 'consume' and pending and pending[0] == generation:
                pending.pop(0)
            elif (action == 'drain_events' and generation == 0 and stopping and not drained
                  and phase == 'cleanup_return_attempted'):
                discarded.extend(pending)
                pending.clear()
                drained = True
            elif (action == 'reuse' and phase == 'notified' and 0 < generation <= current
                  and not stopping):
                # Existing reuse traces imply successful receipt of the current
                # notification. An old return need not consume the new one.
                if generation != current:
                    displaced.append((generation, current))
                elif current in pending:
                    pending.remove(current)
                phase = 'posted'
            elif action == 'cleanup' and stopping and phase in ('suppressed', 'notified'):
                phase = 'cleanup_return_attempted'
            else:
                raise ValueError('out-of-order GLINK delivery event')
        return dict(phase=phase, queued=tuple(queued), recycled=tuple(recycled),
                    displaced=tuple(displaced), pending_events=tuple(pending),
                    shutdown_frees=tuple(discarded), release_allowed=False)

    @staticmethod
    def replay_tcpci_creation(result, *, record_allocated):
        """Model the reviewed 0x3310 record branch after operation 258."""
        if (type(result) is not int or not -(1 << 31) <= result < 1 << 31
                or type(record_allocated) is not bool):
            raise ValueError('invalid thread creation result')
        handle = result if result >= 0 else None
        # The descriptor's low two bits are zero. Failure leaves the stack
        # output unknown, even if the record path is taken.
        return dict(handle=handle, status=0 if handle is not None else -1,
                    record_offset=20 if record_allocated else None,
                    record_handle=handle if record_allocated else None,
                    join_target_verified=False, release_allowed=False)

    @staticmethod
    def replay_sc8547_flag(result):
        """Only the 0x0f update and mask test on the candidate SC8547 path."""
        if type(result) is not int or not -0x80000000 <= result <= 255:
            raise ValueError('invalid SMBus byte result')
        cached = result if result >= 0 else 0
        return dict(cached=cached, read_ok=result >= 0, mask_set=bool(cached & 8),
                    input_protection_verified=False, release_allowed=False)

    @staticmethod
    def replay_sc8547_block(result, data=b''):
        """Second implementation, assuming only the returned prefix was written."""
        if (type(result) is not int or not -0x80000000 <= result <= 10
                or type(data) is not bytes or len(data) != max(0, result)):
            raise ValueError('invalid SC8547 block')
        cached = 255 if result < 0 else data.ljust(10, b'\0')[9]
        return dict(cached=cached, complete=result == 10,
                    input_protection_verified=False, release_allowed=False)

    @classmethod
    def replay_cp_status(cls, *, result, data, previous, pending):
        """SC8547 second implementation. +3102 mirrors byte 0, not byte 9.
        Limit the simulated software clear to bits 7 and 3 on the report path.
        """
        if (type(previous) is not int or not 0 <= previous <= 255
                or type(pending) is not int or not 0 <= pending < 2**32):
            raise ValueError('invalid CP cache')
        block = cls.replay_sc8547_block(result, data)
        mirror = previous if result < 0 else (data[0] if data else 0)
        flags = (pending | mirror) & 0x88
        return dict(block, mirror=mirror, mirror_updated=result >= 0, flags=flags,
                    pending_after=pending & ~flags, mirror_after=mirror,
                    independent_trip_verified=False)

    @staticmethod
    def replay_diag_commit(used, length, threshold):
        """Accepted b17 record, after the bounds and trailer checks."""
        if (any(type(value) is not int or not 0 <= value <= 0xffffffff
                for value in (used, length, threshold)) or length > 0xffff):
            raise ValueError('invalid diagnostic counters')
        total = (used + length) & 0xffffffff
        signal = total >= threshold
        return dict(counter=0 if signal else total, wrapped=total < used,
                    operation=265 if signal else None, join_verified=False,
                    release_allowed=False)

    @staticmethod
    def replay_close_batch(events):
        """Service shutdown for distinct channels. Tokens identify objects, not wire IDs."""
        if type(events) is not tuple:
            raise ValueError('invalid GLINK shutdown trace')
        active, closing, seen = set(), set(), set()
        stopped = waiting = drained = fault = False
        wakes = 0
        for event in events:
            if (type(event) is not tuple or len(event) != 2 or type(event[1]) is not int
                    or event[1] < 0 or drained or fault):
                raise ValueError('invalid shutdown event')
            action, token = event
            if action == 'open' and not stopped and token not in seen:
                seen.add(token)
                active.add(token)
            elif action == 'stop' and token == 0 and not stopped:
                stopped = True
            elif action == 'move' and stopped and token in active:
                active.remove(token)
                closing.add(token)
            elif action == 'wait' and stopped and closing and not active and token == 0 and not waiting:
                waiting = True
            elif action == 'wake' and waiting and token == 0:
                waiting = False
                wakes += 1
            elif action == 'state_1' and token in closing:
                # Assumes a live +12 service pointer and successful unlink.
                closing.remove(token)
            elif action == 'missing_owner' and token in closing:
                fault = True
            elif action == 'drain' and stopped and not (waiting or active or closing) and token == 0:
                drained = True
            else:
                raise ValueError('out-of-order shutdown event')
        return dict(close_count=len(closing), waiting=waiting, wake_count=wakes,
                    notification_walk=drained, owner_error=fault, release_allowed=False)

    @staticmethod
    def replay_smem_ack(capacity, cursor, mailbox_result, *, client_completion):
        """Eight-byte command 11 after TX space was obtained, with an aligned ring."""
        if (type(capacity) is not int or not 16 <= capacity <= 0xfffffff8 or capacity % 8
                or type(cursor) is not int or not 0 <= cursor < capacity or cursor % 8
                or type(mailbox_result) is not int or not -0x80000000 <= mailbox_result < 20
                or type(client_completion) is not bool):
            raise ValueError('invalid SMEM ACK')
        # The driver calls client_txdone with zero regardless of mailbox result.
        # When selected, that path clears the current slot, possibly an older TX.
        return dict(published_cursor=(cursor + 8) % capacity, mailbox_accepted=mailbox_result >= 0,
                    client_slot_clear=client_completion, local_status=0,
                    peer_receipt_verified=False, release_allowed=False)

    @staticmethod
    def replay_adsp_vphy(events):
        """One registered IC and at most one outstanding function 713 lookup."""
        if type(events) is not tuple:
            raise ValueError('invalid VOOC PHY trace')
        registered = online = pending = False
        replies = callbacks = 0
        for event in events:
            if event == 'register' and not registered:
                registered = True
            elif event == 'init' and registered and not online:
                online = True
            elif event == 'exit' and online:
                online = False
            elif event == 'lookup_713' and online and not pending:
                pending = True
            elif event in ('invoke', 'missing_ops') and pending:
                pending = False
                replies += 1
                callbacks += int(online and event == 'invoke')
            else:
                raise ValueError('unavailable VOOC PHY operation')
        return dict(registered=registered, online=online, pending=pending, zero_returns=replies,
                    callbacks=callbacks, runtime_binding_verified=False,
                    current_verified=False, release_allowed=False)

    @staticmethod
    def replay_adsp_cool_down(level, parameter, selector, outcome):
        """Inject a selected ADSP callback. The reply wrapper discards transport status."""
        if (any(type(v) is not int or not 0 <= v <= 0xffffffff for v in (level, parameter))
                or type(selector) is not int or not 0 <= selector <= 255
                or outcome not in ('offline', 'write_error', 'timeout', 'remote_error', 'complete')):
            raise ValueError('invalid ADSP cool-down trace')
        return dict(opcode=768 if selector == 1 else 49, property_id=74 if selector == 1 else 28,
                    opcode_offset=272 if selector == 1 else 624,
                    packed_value=(level & 255) | ((parameter & 65535) << 16),
                    attempted=outcome != 'offline', completion=outcome in ('remote_error', 'complete'),
                    transport_result={'offline': 0, 'timeout': -110, 'remote_error': -61,
                                      'complete': 0}.get(outcome),
                    wrapper_result=0, hardware_feedback=False, release_allowed=False)

    @staticmethod
    def replay_vooc_send(value, *, extended, online, debug_enabled=False, blocked=False):
        """Construct the initial host request only when battery_chg_write reaches GLINK."""
        if (type(value) is not int or not 0 <= value <= 0xffffffff
                or any(type(x) is not bool for x in (extended, online, debug_enabled, blocked))):
            raise ValueError('invalid VOOC sender')
        opcode, prop = (768, 74) if extended else (49, 28)
        attempted = online and not (debug_enabled and blocked)
        return dict(words=(32778, 1, opcode, 0, prop, value) if attempted else None,
                    local_result=None if attempted else 0, delivery_verified=False,
                    hardware_verified=False, release_allowed=False)

    @staticmethod
    def replay_vooc_setter(opcode, prop, value, *, present, cached, receiver=0xbaf48):
        """One delivered 32778 message in either reviewed b17 loop."""
        if (type(opcode) is not int or type(prop) is not int or (opcode, prop) not in ((49, 28), (768, 74))
                or type(receiver) is not int or receiver not in (0xbaf48, 0xb8d34)
                or type(present) is not bool or present != (cached is not None)
                or any(type(n) is not int or not 0 <= n <= 0xffffffff
                       for n in ([value, cached] if present else [value]))):
            raise ValueError('invalid VOOC request')
        handled = receiver == 0xbaf48 and opcode == 49
        changed = handled and present and cached != value
        return dict(setter_reached=handled, property_mirror=value if handled else None,
                    changed=changed, cached=value if changed else cached,
                    hardware_verified=False, release_allowed=False)

    @staticmethod
    def replay_vooc_level(first, second, *, lower, upper, fallback):
        """The +140 clear branch samples +60 then +62. No physical units assumed."""
        if (any(type(n) is not int or not 0 <= n <= 0xffffffff for n in (first, second))
                or any(type(n) is not int or not 0 <= n <= 255 for n in (lower, upper, fallback))
                or lower > upper):
            raise ValueError('invalid VOOC level')
        level, parameter = first & 255, second >> 16
        result = None
        if not lower <= level <= upper:
            result = fallback
        elif level == 1:
            result = 15
        elif 2 <= level <= 11:
            result = 5 * (level + 1)
        elif level == 12:
            result = 63
        elif 13 <= level <= 25:
            result = level * 5
        if level == 1 and parameter:
            result = (parameter // 100) & 255
        return dict(level=level, parameter=parameter, candidate=result, changed_between_reads=first != second,
                    current_verified=False, release_allowed=False)

    @staticmethod
    def replay_vooc_selection(request, *, limit42, limit44, limit45, limit46,
                              previous38, previous39, soc, countdown):
        """Stable object, direct caller at 0x7517c. All levels are firmware codes."""
        if (any(type(v) is not int or not 0 <= v <= 255 for v in
                (request, limit42, limit44, limit45, limit46, previous38, previous39, countdown))
                or type(soc) is not int or not 0 <= soc <= 65535):
            raise ValueError('invalid VOOC selection')
        level = min(request, limit42, limit44, limit45)
        if limit46:
            level = min(level, limit46)
        floor = 20 if soc > 85 else 30 if soc > 75 else 0
        if floor:
            level = min(level, previous39)
        next39 = max(level, floor)
        if floor and next39 == floor:
            limit42 = min(limit42, next39)
        return dict(level38=level, level39=next39, limit42=limit42,
                    countdown=5 if level != previous38 else countdown,
                    hardware_verified=False, release_allowed=False)

    @staticmethod
    def replay_vooc_countdown(countdown, first, second):
        """Only the nonzero +56 branch of 0x71310, after earlier overrides."""
        if (any(type(v) is not int or not 0 <= v <= 255 for v in (countdown, first, second))
                or not countdown):
            raise ValueError('inactive VOOC countdown')
        return dict(countdown=countdown - 1, byte1=first | 0xf8, byte2=second | 3,
                    transmitted=False, release_allowed=False)

    @staticmethod
    def replay_vooc_dispatch(first, second, *, shifted, device, callback_result):
        """Synthetic b17 reply after successful preparation. None denotes an absent slot."""
        if (any(type(v) is not int or not 0 <= v <= 255 for v in (first, second, device))
                or type(shifted) is not bool or (callback_result is not None and
                    (type(callback_result) is not int or not 0 <= callback_result <= 65535))):
            raise ValueError('invalid VOOC dispatch')
        source = first | ((second & 3) << 8)
        bits = 0
        for index in range(10):
            bits |= ((source >> index) & 1) << (9 - index)
        if shifted:
            bits >>= 1
        called = device <= 10 and callback_result is not None
        status = callback_result if called else (514 if device > 10 else 513)
        return dict(args=(device, bits >> 8, bits & 255), called=called, status=status,
                    wrapper_result=512 if status else 0, hardware_verified=False, release_allowed=False)

    @staticmethod
    def replay_vooc_slot(first, second, *, shifted, device, model, sid, prior_high,
                         read_status=0, high_status=0, low_status=0, detached=False):
        """Inject b17 register-helper results. No bus access, even on success."""
        if (any(type(v) is not int or not 0 <= v <= 255 for v in (model, sid, prior_high))
                or any(type(v) is not int or not 0 <= v <= 65535
                       for v in (read_status, high_status, low_status))
                or type(detached) is not bool or (read_status and high_status)):
            raise ValueError('invalid VOOC register replay')
        selected = model in (50, 71, 89) and not detached
        # The second helper replaces the first status, even after a failed read.
        row = WaffleHal.replay_vooc_dispatch(first, second, shifted=shifted, device=device,
                                            callback_result=low_status if selected else None)
        writes = []
        if row['called']:
            _, high, low = row['args']
            if not read_status:
                writes.append((sid, 0x2991, (prior_high & 0xfc) | high, high_status))
            writes.append((sid, 0x2992, low, low_status))
        return dict(row, writes=tuple(writes), first_status=(read_status or high_status) if row['called'] else None,
                    masked_failure=bool(row['called'] and (read_status or high_status) and not low_status),
                    readback_verified=False)

    @classmethod
    def replay_vooc_scan7(cls, records, first, second, *, shifted, prior_high):
        """Use only the validated base record. Never infer a live binding from a table."""
        record = cls.replay_device7_record(records)
        row = cls.replay_vooc_slot(first, second, shifted=shifted, prior_high=prior_high,
                                   device=7, model=record['model'] or 0, sid=7)
        return dict(row, model=record['model'], binding_verified=False)

    @staticmethod
    def replay_pmic_ordinal(records, ordinal, *, configured, copy_ok):
        """b17+0x159e50, physical slot order. Only the host checks base SID provenance."""
        if (type(records) is not bytes or len(records) != 113 or type(copy_ok) is not bool
                or any(type(v) is not int or not 0 <= v <= 255 for v in (ordinal, configured))):
            raise ValueError('invalid PMIC ordinal')
        status = 512 if copy_ok else 515
        selected = None
        base = False
        if copy_ok:
            next_base = 0
            for index in range(11):
                start = 1 + index * 8
                model, *rest = records[start:start+8]
                count, sid = rest[4:6]
                candidate = index >= next_base
                if candidate and model not in (0, 92):
                    next_base = index + max(1, count)
                if model not in (32, 41, 50, 76, 89, 71):
                    continue
                if ordinal:
                    ordinal -= 1
                    continue
                selected = (index, model, *rest[:4])
                base = candidate and count > 0 and sid == index
                status = 0
                break
        return dict(configured=configured, selected=selected, plausible_base=base, status=status,
                    vooc_binding_verified=False, release_allowed=False)

    @classmethod
    def replay_register_lease(cls, previous, *, removed_id, published_id, payload, events):
        """One override lookup, an optional invalidation and a later MMS consumer."""
        if (any(type(n) is not int or not 0 <= n < 2**31 for n in (removed_id, published_id))
                or type(events) is not tuple or type(previous) is not bytes or len(previous) != 512
                or type(payload) is not bytes):
            raise ValueError('invalid gauge publication')
        changed = removed_id != published_id
        live = attached = True
        copied = replaced = consumed = False
        snapshot = None
        for event in events:
            if consumed:
                raise ValueError('completed gauge lease')
            if event == 'unlink' and live:
                live = False
            elif event == 'detach' and attached:
                attached = False
            elif event == 'copy' and not copied:
                copied = True
                if attached and live and not changed and published_id == 458:
                    snapshot = cls.replay_register_item(previous, override=payload)
            elif event == 'reuse' and copied and attached:
                replaced = True
            elif event == 'consume' and copied:
                consumed = True
            else:
                raise ValueError('invalid gauge lease event')
        return dict(selector_changed=changed, copied=snapshot is not None,
                    host_diagnostic=consumed and attached and not replaced and snapshot is not None
                    and snapshot['tracking_nonempty'], candidate_bytes=0, release_allowed=False)

    @staticmethod
    def replay_context_slot(source, target, *, same_object, record, copy_ok, flags=4):
        """Candidate trap 103 operation 2 after successful thread lookup.

        The input record supplies P itself. Never dereference a firmware address.
        """
        masks = (0x7f, 0x7e, 0, 0, 0x60, 0, 0)
        if (any(type(n) is not int or not 0 <= n < len(masks) for n in (source, target))
                or type(same_object) is not bool or type(copy_ok) is not bool
                or (same_object and source != target) or type(record) is not bytes or len(record) != 64
                or type(flags) is not int or not -(2**31) <= flags < 2**31):
            raise ValueError('invalid context record')
        permitted = source in (0, 1, 4) and (same_object or bool(masks[source] & (1 << target)))
        publish = permitted and copy_ok and bool(flags & 4)
        pointer = int.from_bytes(record[44:48], 'little') if publish else None
        return dict(profile_gate=permitted, pointer=pointer, shared_profile=source == target,
                    saved_word_offset=44, saved_word_verified=False, release_allowed=False)

    @classmethod
    def replay_initial_context(cls, *, init_status, copy_ok, limits):
        """b9+7c4f4 with a stable profile-0 caller and successful lookup.

        Failure skips the store to P+44, yet publication is attempted. Never
        substitute the initial image word or a prior handle for that missing store.
        """
        if type(init_status) is not int or not -(2**31) <= init_status < 2**31:
            raise ValueError('invalid context init status')
        record = bytes(44) + (0xf0009550).to_bytes(4, 'little') + bytes(16)
        slot = cls.replay_context_slot(0, 0, same_object=True, record=record, copy_ok=copy_ok)
        routes = cls.replay_method61_routes(3, limits)
        handle = 3 if init_status >= 0 and slot['pointer'] is not None else None
        return dict(slot, candidate_handle=handle, candidate_routes=routes if handle is not None else (),
                    dispatch_verified=False)

    @classmethod
    def replay_context_replacement(cls, *, method80, limit, replacement, trap_status, limits):
        """b9+7febc with an available context. Track the two words independently.

        A successful host snapshot requires operation 2 to succeed, even if
        the surrounding routine later returns zero. Assume stable profile 0.
        """
        if (any(type(x) is not int or not -(2**31) <= x < 2**31 for x in (method80, trap_status))
                or type(replacement) is not int or not 0 <= replacement < 2**31):
            raise ValueError('invalid replacement context')
        route = cls._qdi_route(3, limit)
        routes = cls.replay_method61_routes(replacement, limits)
        created = method80 >= 0
        accepted = created and trap_status == 0
        return dict(method80_route=route, close_handle=method80 if created else None,
                    stored_word=replacement if created else None,
                    candidate_routes=routes if accepted else (), replacement_verified=False,
                    release_allowed=False)

    @classmethod
    def replay_track_clock(cls, events, *, count, last_s, clock_ns):
        """Persist only the low word of the sched_clock seconds helper."""
        if (type(clock_ns) is not int or not 0 <= clock_ns < 2**64
                or type(last_s) is not int or not 0 <= last_s < 2**32):
            raise ValueError('invalid report clock')
        seconds = (((clock_ns >> 9) * 0x44b82fa09b5a53) >> 75) & 0xffffffff
        delta = (seconds - last_s + 2**31) % 2**32 - 2**31
        return dict(cls.replay_track_report(events, count=count, elapsed=delta),
                    sampled_seconds=seconds, elapsed=delta)

    @classmethod
    def replay_topic_cancel(cls, events, **device):
        """Cancellation of topic+424 cannot synchronize a direct wait-topic call."""
        if type(events) is not tuple:
            raise ValueError('invalid topic work history')
        pending = running = cancelling = synced = False
        waits = []
        for event in events:
            if type(event) is tuple or event == 'stop':
                waits.append(event)
            elif event == 'queue' and not (pending or cancelling):
                pending, synced = True, False
            elif event == 'start' and pending and not running:
                pending, running = False, True
            elif event == 'exit' and running:
                running = False
            elif event == 'cancel' and not cancelling:
                pending, cancelling, synced = False, True, False
            elif event == 'sync' and cancelling and not running:
                cancelling, synced = False, True
            else:
                raise ValueError('invalid topic work transition')
        row = cls.replay_dual_unbind(tuple(waits), **device)
        return dict(row, work_synced=synced, unbind_ready=synced and row['unbind_ready'])

    @classmethod
    def replay_saved_entry(cls, *, config, stack72, produced, **context):
        """Select the source of record+16. Stack+72 needs a successful provider."""
        if (type(config) is not int or not 0 <= config < 2**32 or type(produced) is not bool
                or type(stack72) is not int or not 0 <= stack72 < 2**32):
            raise ValueError('invalid launch record source')
        row = cls.replay_operation2(flags=-1, **context)
        from_stack = bool(config & 128)
        expected = stack72 if from_stack else 0xf012351c
        matches = bool(expected) and (not from_stack or produced) and row['saved_elr'] == expected
        return dict(row, from_stack=from_stack, source_matches=matches,
                    candidate_elr=expected if matches else None)

    @classmethod
    def replay_string_borrow(cls, message, *, previous_slot, events):
        """Item 36 after a type-2 publish. Track owners, never the payload.
        The reader can retain a borrowed pointer after the read lock drops.
        """
        if (not cls._object_identity(message) or type(previous_slot) is not bool
                or type(events) is not tuple or len(events) > 256):
            raise ValueError('invalid MMS borrow')
        slots = {96: message, 104: message if previous_slot else None}
        borrowed = None
        freed = unsafe = False
        for event in events:
            if event == 'release' and not freed:
                freed = True
            elif type(event) is tuple and len(event) == 4 and event[0] == 'refresh':
                # 146c34 zeroes the output. A callback may leave it untouched.
                _, output, notify, is_string = event
                if (type(notify) is not bool or type(is_string) is not bool
                        or (output is not None and not cls._object_identity(output))):
                    raise ValueError('invalid MMS refresh')
                if output and output[0] == message[0] and (output != message) != freed:
                    raise ValueError('inconsistent refresh generation')
                slots[96] = output
                if notify and is_string:
                    slots[104] = output
            elif event == 'copy' and borrowed is not None:
                unsafe |= borrowed == message and freed
                borrowed = None
            elif type(event) is tuple and len(event) == 2 and type(event[1]) is int and event[1] in slots:
                op, slot = event
                if op == 'read' and borrowed is None and slots[slot] is not None:
                    borrowed = slots[slot]
                elif op == 'clear':
                    slots[slot] = None
                else:
                    raise ValueError('invalid cache access')
            elif (type(event) is tuple and len(event) == 3 and event[0] == 'replace'
                  and type(event[1]) is int and event[1] in slots and cls._object_identity(event[2])):
                if event[2][0] == message[0] and (not freed or event[2] == message):
                    raise ValueError('invalid message reuse')
                slots[event[1]] = event[2]
            else:
                raise ValueError('invalid cache history')
        stale = tuple(k for k, owner in slots.items() if freed and owner == message)
        return dict(stale_slots=stale, stale_copy=unsafe, borrowed=borrowed is not None,
                    retired=freed and not stale and borrowed is None and not unsafe,
                    cache_invalidation_verified=False)

    @classmethod
    def replay_track_upload(cls, request, *, initial_queue, attempts, completion, wait):
        """Serialized worker. Each attempt records (send status, retry queued).
        Cancellation and userspace consumption require separate observations.
        """
        if (not cls._object_identity(request) or type(initial_queue) is not bool
                or type(attempts) is not tuple or len(attempts) > 4
                or (completion is not None and not cls._object_identity(completion))
                or type(wait) is not int or not 0 <= wait <= 750):
            raise ValueError('invalid tracker observation')
        queued, sent, retries = initial_queue, False, 3
        for attempt in attempts:
            if (not queued or type(attempt) is not tuple or len(attempt) != 2
                    or type(attempt[0]) is not int or not -2**31 <= attempt[0] < 2**31):
                raise ValueError('unexpected tracker worker')
            result, retry = attempt
            sent = result == 0
            if not sent and retries > 0:
                if type(retry) is not bool:
                    raise ValueError('missing retry observation')
            elif retry is not None:
                raise ValueError('unreachable retry')
            queued = retry is True
            retries -= 1
        return dict(queued=queued, retry_delay_ticks=125 if attempts and queued else None,
                    complete_called=sent, completion_matches=sent and wait > 0 and completion == request,
                    user_ack_verified=False)

    @classmethod
    def replay_upload_timeout(cls, *, pending, cancel_result, stopped, drained, **upload):
        """A pending-bit snapshot may miss an executing retry producer."""
        row = cls.replay_track_upload(**upload)
        if (upload['wait'] != 0 or type(pending) is not bool or type(stopped) is not bool
                or (type(cancel_result) is not bool if pending else cancel_result is not None)
                or (drained is not None and not cls._object_identity(drained))):
            raise ValueError('invalid timeout cancellation')
        return dict(row, cancel_called=pending, drain_matches=stopped and drained == upload['request'])

    @staticmethod
    def replay_scheduler_ring(*, path, mask, size, cursor, before, after, halves=None):
        """b4+1168 writes the cursor before both halves of the record.
        Compare harness generations around the read, including ring wrap.
        """
        events = {0x2b4c: 0, 0x2bf0: 10, 0x2540: 28}
        if (type(path) is not int or path not in events
                or (halves is not None and (type(halves) is not tuple or len(halves) != 2
                    or any(x is not None and (type(x) is not int or not 0 <= x < 2**32) for x in halves)))
                or any(type(x) is not int or not 0 <= x < 2**32 for x in (mask, size, cursor, before, after))
                or size < 16 or size % 16 or cursor % 16 or cursor >= size):
            raise ValueError('invalid trace ring')
        event = events[path]
        enabled = bool(mask & (1 << event))
        # Hexagon packet +1194 forms the record address using the old r14.
        next_cursor = (cursor+16) % size if enabled else cursor
        # Event 28 writes only the header. Never consume the old payload.
        same_epoch = enabled and before == after
        header = same_epoch and halves is not None and halves[0] == before
        payload = header and event != 28 and halves[1] == before
        return dict(enabled=enabled, offset=cursor if enabled else None, next_cursor=next_cursor, tag=0x800 | event,
                    same_epoch=same_epoch, header_matches=header, payload_matches=payload,
                    stable_sample=header if event == 28 else payload, execution_verified=False)

    @classmethod
    def replay_trap_close_feedback(cls, *, enabled, slow, saved_pc, returned_pc, service_result, **close):
        """Conditional trap1(2) path with a direct trap1(0) return.
        Slow scheduling needs its own continuation record.
        """
        if (type(enabled) is not bool or type(slow) is not bool
                or any(x is not None and (type(x) is not int or not 0 < x < 2**32 or x % 4)
                       for x in (saved_pc, returned_pc))
                or (service_result is not None and
                    (type(service_result) is not int or not -2**31 <= service_result < 2**31))):
            raise ValueError('invalid trap close')
        row = cls.replay_close_return(route='trap', **close)
        direct = (enabled and not slow and saved_pc == returned_pc == 0xf00422cc
                  and service_result is not None and service_result == close['status'])
        return dict(row, direct_return=direct, slow_dispatch=enabled and slow,
                    saved_pc_offset=64 if enabled and slow else None,
                    chain_matches=direct and row['chain_matches'],
                    close_matches=direct and row['close_matches'])

    @classmethod
    def replay_slow_schedule(cls, *, thread, selected, outgoing, ring, **close):
        """Conditional b3+3450 tail, after both notification calls return."""
        row = cls.replay_trap_close_feedback(**close)
        if (not row['slow_dispatch'] or not cls._object_identity(thread)
                or (selected is not None and not cls._object_identity(selected))
                or type(ring) is not dict or ring.get('path') != 0x2540):
            raise ValueError('invalid slow dispatch')
        event = cls.replay_scheduler_ring(**ring)
        schedule = cls.replay_trap_schedule(outgoing, selected[0] if selected else None)
        return dict(row, schedule=schedule, event_matches=event['stable_sample'],
                    same_thread=thread == selected, thread_status=-4370)

    @classmethod
    def replay_bound_writes(cls, *, base, stores, initial, observed):
        """Injected little-endian stores, including computed pointer aliases."""
        if (type(base) is not int or base not in (0xfe007000, 0xf04a9124)
                or type(stores) is not tuple or len(stores) > 256
                or any(type(x) is not int or not 0 <= x < 2**32 for x in (initial, observed))):
            raise ValueError('invalid bound history')
        data = bytearray(initial.to_bytes(4, 'little'))
        changed = False
        for store in stores:
            if (type(store) is not tuple or len(store) != 3 or type(store[0]) is not int
                    or type(store[1]) is not int or not 0 < store[0] < 2**32
                    or not -2**31 <= store[1] < 2**31 or type(store[2]) is not bytes
                    or not 0 < len(store[2]) <= 4096):
                raise ValueError('invalid computed store')
            pointer, delta, payload = store
            start = pointer + delta
            if cls._overlapping_writes(((start, len(payload)),), (base, 4)):
                lo, hi = max(base, start), min(base+4, start+len(payload))
                data[lo-base:hi-base] = payload[lo-start:hi-start]
                changed = True
        return dict(touched=changed, matches=int.from_bytes(data, 'little') == observed,
                    unchanged=not changed and initial == observed, writer_verified=False)

    @classmethod
    def replay_cache_copy(cls, *, base, source, target, snapshot, initial, observed):
        """Snapshot precedes the copy, including overlapping source and destination."""
        if (type(snapshot) is not bytes or not 0 < len(snapshot) <= 4096
                or any(type(x) is not int or not 0 < x <= 2**32-len(snapshot) for x in (source, target))):
            raise ValueError('invalid cache copy')
        row = cls.replay_bound_writes(base=base, stores=((target, 0, snapshot),),
                                     initial=initial, observed=observed)
        lo, hi = max(source, base), min(source+len(snapshot), base+4)
        if lo < hi and snapshot[lo-source:hi-source] != initial.to_bytes(4, 'little')[lo-base:hi-base]:
            raise ValueError('source contradicts bound')
        return dict(row, aliases=abs(source-target) < len(snapshot), reads_bound=lo < hi)

    @classmethod
    def replay_virq_handoff(cls, *, owner, queued, finished, producers_stopped, **registration):
        """Conditional VIRQ 19 dispatch to the wireless present worker.
        A false queue result may mean this work was already pending.
        """
        if (not cls._object_identity(owner) or type(queued) is not bool or type(producers_stopped) is not bool
                or (finished is not None and not cls._object_identity(finished))):
            raise ValueError('invalid wireless worker')
        row = cls.replay_partial_drain(**registration)
        return dict(row, work_offset=0x1560, fresh_queue=queued,
                    handoff_matches=row['drain_matches'] and producers_stopped and finished == owner)

    @classmethod
    def replay_wireless_followup(cls, *, camera_vote, retry_queue, worker, force_vote, vote_result, **present):
        """Selected +5472 branch. Cancellation is asynchronous. An already
        queued +4880 worker can run even if the new enqueue returns false.
        """
        row = cls.replay_virq_handoff(**present)
        if (type(camera_vote) is not int or not -2**31 <= camera_vote < 2**31
                or (camera_vote > 0 and type(retry_queue) is not bool)
                or (camera_vote <= 0 and retry_queue is not None)
                or (worker is not None and not cls._object_identity(worker))
                or (worker is None) != (force_vote is None)
                or (force_vote is not None and (type(force_vote) is not int or not -2**31 <= force_vote < 2**31))
                or (vote_result is not None and (type(vote_result) is not int or not -2**31 <= vote_result < 2**31))):
            raise ValueError('invalid wireless follow-up')
        mode_call = force_vote is not None and force_vote > 0
        if mode_call != (vote_result is not None):
            raise ValueError('unexpected vote result')
        return dict(row, attempted=camera_vote > 0, mode_zero_call=mode_call,
                    worker_matches=worker == present['owner'], hardware_verified=False)

    @staticmethod
    def replay_mode_loop(*, count, output, status, vote, cancel, enqueue):
        """77584 branch after engineering checks. Output starts at zero.
        Model the code's use of the output even when method 112 fails.
        """
        if (type(count) is not int or not 0 <= count < 2**32
                or type(status) is not int or not -2**31 <= status < 2**31
                or (output is not None and (type(output) is not int or not 0 <= output < 2**32))):
            raise ValueError('invalid RX sample')
        query = count >= 30 and output in (2, 3, 4)
        valid_vote = type(vote) is int and -2**31 <= vote < 2**31
        if (query and not valid_vote) or (not query and vote is not None):
            raise ValueError('unexpected mode vote')
        requeue = query and vote > 0
        if any((type(x) is not bool if requeue else x is not None) for x in (cancel, enqueue)):
            raise ValueError('unexpected mode cancellation')
        return dict(vote_checked=query, retry_attempted=requeue, retry_queued=enqueue is True,
                    read_succeeded=status == 0 and output is not None, drained=False, hardware_verified=False)

    @staticmethod
    def replay_context_switch(*, ssr, selector, probe, restored_ssr, helper_returned):
        """b4+5ce8 compares a seven-bit selector. A non-returning helper
        cannot establish restoration, even when the saved value is known.
        """
        if (any(type(v) is not int or not 0 <= v < 2**32 for v in (ssr, probe))
                or type(selector) is not int or not 0 <= selector <= 255
                or type(helper_returned) is not bool
                or (restored_ssr is not None and (type(restored_ssr) is not int
                    or not 0 <= restored_ssr < 2**32 or not helper_returned))):
            raise ValueError('invalid context switch')
        original, selected = (ssr >> 8) & 127, selector & 127
        return dict(switched=original != selected, selected=selected, slot=probe if probe <= 255 else None,
                    restored=restored_ssr is not None and (restored_ssr >> 8) & 127 == original,
                    restore_reached=original != selected and helper_returned,
                    probe_error=12 if probe > 255 else None,
                    mapping_verified=False)

    @classmethod
    def replay_context_probe(cls, *, probe, decode_result, **context):
        """Follow b4+5b94 miss and +5bbc injected decode failure separately.
        The pinned +6ce0 clears r0 on normal return. See replay_tlb_entry.
        """
        if type(probe) is not int or not 0 <= probe < 2**32:
            raise ValueError('invalid probe')
        miss = probe > 255
        if (miss and decode_result is not None) or (not miss and
                (type(decode_result) is not int or not -2**31 <= decode_result < 2**31)):
            raise ValueError('unexpected TLB decode')
        stalled = not miss and decode_result != 0
        row = cls.replay_context_switch(probe=probe, helper_returned=not stalled, **context)
        return dict(row, fatal_path=stalled, restore_unconfirmed=row['switched'] and not row['restored'])

    @staticmethod
    def replay_firmware_wait(*, wait, state, locked_state=None, needs_buffer=False, buffer=False,
                             teardown=()):
        """Kernel fallback at 8d4c44. Keep the later buffer assignment separate.
        Model one request with no additional state change after the locked check.
        """
        if (type(wait) is not int or not -2**31 <= wait < 2**63
                or type(state) is not int or not 0 <= state <= 3
                or any(type(x) is not bool for x in (needs_buffer, buffer))
                or type(teardown) is not tuple or teardown not in ((), ('del',), ('del', 'put'))):
            raise ValueError('invalid firmware wait')
        status = -110 if wait == 0 else (-2 if state == 3 else min(0, wait))
        cleanup = status < 0 and status != -2
        if cleanup:
            if type(locked_state) is not int or not 0 <= locked_state <= 3:
                raise ValueError('missing locked state')
        elif locked_state is not None:
            raise ValueError('unexpected cleanup')
        abort = cleanup and locked_state < 2
        final = 3 if abort else (locked_state if cleanup else state)
        if final == 3 and status == -512:
            status = -4
        elif final != 3 and needs_buffer and not buffer:
            status = -12
        return dict(status=status, state=final, cleanup=cleanup, complete_all=abort,
                    teardown_matches=len(teardown) == 2, assign_candidate=status == 0 and len(teardown) == 2,
                    waiter_exit_verified=False)

    @classmethod
    def replay_firmware_assignment(cls, *, request, private, length, data, state_at_lock, **wait):
        """8d3ab4 checks +80 and +64 under the lock, then copies +72.
        A zero return alone does not establish ownership or usable data.
        """
        row = cls.replay_firmware_wait(**wait)
        if (not row['assign_candidate'] or not cls._object_identity(request)
                or not cls._object_identity(private) or type(length) is not int or not 0 <= length < 2**64
                or type(data) is not bool or type(state_at_lock) is not int or not 0 <= state_at_lock <= 3):
            raise ValueError('invalid firmware assignment')
        assigned = length != 0 and state_at_lock != 3
        return dict(row, assignment_status=0 if assigned else -2,
                    buffer_matches=assigned and data and private == request and state_at_lock == 2,
                    consumer_verified=False)

    @classmethod
    def replay_refresh_source(cls, message, *, pc, output, borrowed=False):
        """A reached item_update call for a string item with a mirrored slot.
        The call sites identify the third argument. Item selection is separate.
        """
        sources = {0x146b78: 'read', 0x147118: 'publish', 0xa79cc: 'balance',
                   0x156eec: 'sub_gauge', 0x157adc: 'gauge'}
        if type(pc) is not int or pc not in sources or type(borrowed) is not bool:
            raise ValueError('unknown refresh call')
        notify = pc != 0x146b78
        events = (('read', 96),) if borrowed else ()
        events += (('refresh', output, notify, True), 'release')
        if borrowed:
            events += ('copy',)
        row = cls.replay_string_borrow(message, previous_slot=True, events=events)
        return dict(row, source=sources[pc], mirror_updated=notify)

    @classmethod
    def replay_producer_drain(cls, owner, *, path, events):
        """Ordered host observations for tracker or RX work. Start with a
        live producer. A worker can enqueue another run before returning.
        """
        if (not cls._object_identity(owner) or path not in ('tracker', 'rx')
                or type(events) is not tuple or len(events) > 256):
            raise ValueError('invalid drain history')
        pending = running = stopped = requested = released = False
        unsafe = False
        for pair in events:
            if type(pair) is not tuple or len(pair) != 2 or not cls._object_identity(pair[1]):
                raise ValueError('invalid producer observation')
            op, key = pair
            if key != owner:
                raise ValueError('wrong work generation')
            if op == 'stop_request' and not requested and not stopped:
                requested = True
            elif op == 'stop_confirmed' and not stopped:
                stopped = True
            elif op == 'queue' and not stopped and not pending:
                pending = True
            elif op == 'start' and pending and not running:
                pending, running = False, True
            elif op == 'retry' and running and not pending and path == 'tracker':
                pending = True
            elif op == 'cancel_pending' and pending:
                pending = False
            elif op == 'finish' and running:
                running = False
            elif op == 'release' and not released:
                released = True
                unsafe = not stopped or pending or running
            else:
                raise ValueError('invalid work transition')
        return dict(offset=2128 if path == 'tracker' else 4880, pending=pending, running=running,
                    stopped=stopped, drain_matches=stopped and not pending and not running and not unsafe,
                    premature_release=unsafe, release_allowed=False)

    @staticmethod
    def replay_ring_reader(*, token, htid, size, cursor, tags, before, after):
        """b3+9f80 examines slot byte +6. Only the host supplies epochs."""
        if (any(type(x) is not int or not 0 <= x < 2**32 for x in (token, htid, size, cursor, before, after))
                or htid > 7 or not 16 <= size <= 1 << 29 or size % 16 or cursor >= size or cursor % 16
                or type(tags) is not bytes or len(tags) > 32):
            raise ValueError('invalid scheduler snapshot')
        offset = token & ((1 << 29)-1)
        valid = token >> 29 == htid and offset < size and not offset % 16
        span = (cursor-offset if cursor >= offset else size-offset) if valid else 0
        count = min(span, 512)//16
        if len(tags) != count:
            raise ValueError('unexpected ring window')
        hit = any(tag in (0, 1, 9) for tag in tags)
        # 9fdc/9ff8 set r3 to -4 only when another window is needed.
        repeat = valid and not hit and (cursor < offset or span > 512)
        next_token = ((htid << 29) | ((offset+count*16) % size)) if repeat else None
        return dict(valid=valid, hit=hit, count=count, rewind=4 if repeat else 0, next_token=next_token,
                    result=next_token if repeat else int(not valid or hit),
                    same_epoch=valid and before == after, execution_verified=False)

    @classmethod
    def replay_scheduled_target(cls, *, selected, published, saved, jumped, **slow):
        """b4+2af8 captures +256 before the timer helper and event 0."""
        if (not cls._object_identity(selected) or not cls._object_identity(published)
                or any(type(pc) is not int or not 0 < pc < 2**32 or pc % 4 for pc in (saved, jumped))):
            raise ValueError('invalid continuation')
        row = cls.replay_slow_schedule(selected=selected, **slow)
        return dict(row, target_matches=row['same_thread'] and published == selected and saved == jumped,
                    execution_verified=False)

    @classmethod
    def replay_directory_zero(cls, *, allocation, bound, split, entries, second):
        """b9+7c348 aligns the directory. Later fills use separate allocations.
        Reject truncated extents rather than deriving a non-overlap from wrap.
        """
        if (type(split) is not bool or type(bound) is not int or not 0 <= bound < 2**32
                or type(entries) is not int or entries <= 0 or type(allocation) is not int
                or allocation <= 0 or type(second) is not int or second <= 0):
            raise ValueError('invalid configuration extent')
        start = (allocation+7) & ~7
        count = bound + (2 if split else 1)
        if 16*count+7 >= 2**32 or allocation + 16*count+7 > 2**32:
            raise ValueError('directory size overflow')
        spans = ((start, 16*count), (second, 4*entries))
        hits = tuple(base for base in (0xfe007000, 0xf04a9124)
                     if cls._overlapping_writes(spans, (base, 4)))
        return dict(directory=start, spans=spans, hits=hits, writer_verified=False)

    @staticmethod
    def replay_p9415_mode(*, cached_mode, cached_power, reads):
        """Physical getter 112 on the checked EPP 11W branch. Each read is
        (register, byte or negative error), after any bus-level retries.
        """
        if (any(type(x) is not int or not 0 <= x < 2**32 for x in (cached_mode, cached_power))
                or type(reads) is not tuple or len(reads) > 2):
            raise ValueError('invalid P9415 mode state')
        remaining = deque(reads)

        def read(reg):
            pair = remaining.popleft() if remaining else None
            if (type(pair) is not tuple or len(pair) != 2 or type(pair[0]) is not int or pair[0] != reg
                    or type(pair[1]) is not int or not -2**31 <= pair[1] <= 255):
                raise ValueError('unexpected P9415 read')
            return pair[1]

        mode, power, status = cached_mode, cached_power, 0
        if not mode:
            raw = read(0x88)
            status = min(0, raw)
            mode = raw if raw in (4, 49) else 0
        if mode == 49 and not power:
            raw = read(0x84)
            status = min(0, raw)
            if not status:
                power = 22 if raw >= 22 else 20 if raw >= 20 else 10
        if remaining:
            raise ValueError('unconsumed mode read')
        output = 1 if mode == 4 else 0
        if mode == 49:
            output = {20: 2, 22: 3, 30: 3}.get(power, 4)
        return dict(status=status, output=None if status else output, mode=mode, power=power,
                    bus_reads=len(reads), hardware_verified=False)

    @classmethod
    def replay_tlb_entry(cls, *, low, high, probe, **context):
        """b4+6ce0 returns zero. Decode the field consumed at +5bf0."""
        if (any(type(x) is not int or not 0 <= x < 2**32 for x in (low, high))
                or type(probe) is not int or not 0 <= probe <= 255):
            raise ValueError('invalid TLB read')
        row = cls.replay_context_probe(probe=probe, decode_result=0, **context)
        flags = ((high >> 12) & 0xc0000) | ((low >> 16) & 0xff00)
        return dict(row, flags=flags, range_call=(((flags >> 8) & 15) | 2) == 7)

    @classmethod
    def replay_firmware_consumer(cls, *, path, received, **assignment):
        """Alternative consumers after assignment, with identity supplied by
        the harness. A matching buffer grants no permission to transmit it.
        """
        if path not in ('async', 'wireless') or (received is not None and not cls._object_identity(received)):
            raise ValueError('invalid firmware consumer')
        row = cls.replay_firmware_assignment(**assignment)
        expected = assignment['request'] if row['assignment_status'] == 0 else None
        matched = expected == received
        eligible = path == 'wireless' and matched and row['buffer_matches'] and assignment['length'] >= 16384
        return dict(row, argument_matches=matched, null_callback=path == 'async' and received is None,
                    version_check_candidate=eligible, transfer_allowed=False)

    @staticmethod
    def _arm64_identity(key):
        # ARM64 object address with room for both links, plus a replay generation.
        return (type(key) is tuple and len(key) == 2
                and type(key[0]) is int and 0 < key[0] <= 2**64-24
                and type(key[1]) is int and 0 < key[1] < 2**32)

    @staticmethod
    def replay_dal_bootstrap(*, directory, locked, reloaded):
        """The dalspinlock marker controls the 4080-byte clear. Reuse
        preserves old payload bytes without proving their provenance.
        """
        if (type(directory) is not bytes or len(directory) != 4096
                or not all(WaffleHal._object_identity(v) for v in (locked, reloaded))):
            raise ValueError('invalid DAL bootstrap')
        retained = directory[4:15] == b'dalspinlock'
        return dict(retained=retained, same_directory=locked == reloaded,
                    first_size=int.from_bytes(directory[:4], 'little') if retained else 32,
                    clear_span=None if retained else (16, 4096), platform_verified=False)

    @staticmethod
    def replay_smb_wait(*, register_status, arm_status, wait_status, signal):
        """25138 follows both requests even when their statuses were
        nonzero. Result 37 bypasses the signal word test.
        """
        if (any(type(n) is not int or not -2**31 <= n < 2**31
                for n in (register_status, arm_status, wait_status))
                or (signal is not None if wait_status == 37 else
                    type(signal) is not int or not 0 <= signal < 2**32)):
            raise ValueError('invalid SMB wait')
        return dict(requests_ok=register_status == arm_status == 0,
                    signal_helper=wait_status != 37 and bool(signal & 1),
                    cleanup_method=283, drain_verified=False)

    @classmethod
    def replay_reset_selection(cls, queues, *, waiter, current, head, prior_word,
                               priority, continuation, outgoing):
        """Stable ready lists at the b4+258c selection point after d894."""
        if (not cls._object_identity(waiter) or not cls._object_identity(current)
                or waiter[0] in cls.validate_ready_lists(queues)):
            raise ValueError('invalid reset waiter')
        row = cls.replay_requeue(queues, candidate=waiter[0], receiver=waiter[0],
                                 priority=priority, continuation=continuation, outgoing=outgoing)
        restore = row['receiver_selected'] and row['continuation'] == 0xfe0018c4 and waiter == current
        wake = cls.replay_glink_close_wake(head=head, prior_word=prior_word,
                                           selected=restore, owner_reset=True)
        return dict(row, **wake)

    @classmethod
    def replay_smb_unregister(cls, *, trap_hit, input_ok, cleanup_status, output_ok, **wait):
        """b9+1018b8 method 283. Copy-out failure can mask completed cleanup."""
        row = cls.replay_smb_wait(**wait)
        if ((type(trap_hit) is not bool if row['signal_helper'] else trap_hit is not None)
                or type(input_ok) is not bool
                or (input_ok and (type(cleanup_status) is not int or not 0 <= cleanup_status < 2**32
                                  or type(output_ok) is not bool))
                or (not input_ok and (cleanup_status is not None or output_ok is not None))):
            raise ValueError('inconsistent timer cleanup trace')
        return dict(row, queue_hit=trap_hit, cleanup_status=cleanup_status,
                    method_status=cleanup_status if output_ok else 6, release_allowed=False)

    @staticmethod
    def replay_transport_binding(features):
        """Only the b9+96318 instance after successful 8fb18 negotiation."""
        if type(features) is not int or not 0 <= features < 2**32:
            raise ValueError('invalid transport features')
        # 95e8c stores r2 at +192 and changes +16/+24 conditionally.
        # 8fb38 selects from the callback return, not that saved word.
        returned = 5
        return dict(saved=features, alternate_hooks=bool(features & 2),
                    returned=returned, queued=not bool(returned & 2),
                    active_instance_verified=False)

    @staticmethod
    def replay_tx_worker(*, states, before, result=None, recheck=None):
        """Normal descriptor (+28 zero). Result is (return code, remaining).
        The worker samples remaining again under a different lock at 204b8.
        """
        if (type(states) is not tuple or len(states) != 2
                or any(type(v) is not int or not 0 <= v <= 255 for v in states)
                or type(before) is not int or not 0 < before <= 528):
            raise ValueError('invalid worker input')
        dispatched = states == (3, 2)
        if not dispatched:
            if result is not None:
                raise ValueError('send on inactive channel')
            action = 'discard'
        else:
            if (type(result) is not tuple or len(result) != 2
                    or type(result[0]) is not int or not -2**31 <= result[0] < 2**31
                    or type(result[1]) is not int or not 0 <= result[1] <= before):
                raise ValueError('invalid send result')
            status, after = result
            if status == -13:
                action = 'defer'
            elif status or after == before:
                action = 'yield'
            else:
                action = 'progress'
        checks = action in ('discard', 'progress')
        if ((type(recheck) is not int or not 0 <= recheck <= 528) if checks else recheck is not None):
            raise ValueError('unexpected descriptor recheck')
        return dict(action=action, unlinked=checks and recheck == 0,
                    local_completion=action == 'progress' and recheck == result[1] == 0,
                    delivery_verified=False)

    @classmethod
    def replay_queued_debug(cls, *, capacity, start, peer_reads, observations):
        """Ordinary worker, one contiguous 528-byte descriptor, stable ring.

        Each attempt supplies the peer read cursor at sizing and at both
        copies. Reject impossible advances under the single-producer
        assumption. A control request for space ends this data-only trace.
        """
        if (type(capacity) is not int or not 32 < capacity <= 0xffffffff or capacity % 8
                or type(start) is not int or not 0 <= start < capacity or start % 8
                or type(peer_reads) is not tuple):
            raise ValueError('invalid queued ring')
        cursor = start
        remaining = 528
        prior = None
        attempts = []
        blocked = False
        for reads in peer_reads:
            if (blocked or not remaining or type(reads) is not tuple or len(reads) not in (1, 3)
                    or any(type(pos) is not int or not 0 <= pos < capacity or pos % 8 for pos in reads)):
                raise ValueError('invalid peer read')
            for pos in reads:
                # Until publication the peer cannot consume the new header.
                if prior is not None and (pos-prior) % capacity > (cursor-prior) % capacity:
                    raise ValueError('peer passed published cursor')
                prior = pos
            free = (reads[0]-cursor) % capacity or capacity
            blocked = free <= 32
            if len(reads) != (1 if blocked else 3):
                raise ValueError('unexpected peer read count')
            if blocked:
                attempts.append((528, 528, free, None, None))
                continue
            length = min(remaining, free-32)
            attempts.append((528, 528, free, True, True))
            remaining -= length
            cursor = (cursor + 16 + ((length+7) & ~7)) % capacity
        row = cls.replay_cursor_publication(tuple(attempts), capacity=capacity, start=start,
                                            observations=observations)
        return dict(row, space_request=blocked, descriptor_complete=remaining == 0,
                    peer_cursor=prior)

    @classmethod
    def replay_space_request(cls, *, control_read, **trace):
        """1728 sends command 13 only after sizing stopped the data path.
        Re-read the peer independently, before writing the eight-byte command.
        A wake or an empty control list alone cannot prove consumption.
        """
        row = cls.replay_queued_debug(**trace)
        size, cursor, peer = trace['capacity'], row['cursor'], row['peer_cursor']
        if not row['space_request']:
            raise ValueError('space request not reached')
        if (type(control_read) is not int or not 0 <= control_read < 2**32
                or control_read % 8):
            raise ValueError('invalid control cursor')
        valid = control_read < size
        if valid and (control_read - peer) % size > (cursor - peer) % size:
            raise ValueError('control read passed publication')
        free = ((control_read - cursor) % size or size) if valid else 0
        # 33f8c requires the command plus eight bytes of headroom. 1734
        # sets the blocked flag even when the copy subsequently fails.
        return dict(row, control_free=free, control_cursor_valid=valid,
                    command_cursor=(cursor + 8) % size if free >= 16 else None,
                    blocked_before_wake=True, retry_verified=False)

    @classmethod
    def replay_tx_reinsert(cls, *, active, deferred):
        """Stable +96 keys, in observed temporary-list removal order.
        Model the merge only, not the competing list selected at 2043c.
        """
        if type(active) is not tuple or type(deferred) is not tuple:
            raise ValueError('invalid channel lists')
        seen = set()
        for item in active + deferred:
            if (type(item) is not tuple or len(item) != 2 or not cls._object_identity(item[0])
                    or item[0][0] in seen or type(item[1]) is not int or not 0 <= item[1] < 2**32):
                raise ValueError('invalid or reused channel')
            seen.add(item[0][0])
        if any(a[1] < b[1] for a, b in zip(active, active[1:])):
            raise ValueError('unordered active list')
        # 8e558 compares strictly greater, so existing peers win ties.
        return tuple(sorted(active + deferred, key=lambda item: item[1], reverse=True))

    @classmethod
    def replay_fcc_node(cls, *, saved, slot, previous_index, parse_result, current):
        """17cb6c with a valid path and output. Model partial writes separately
        from the six b2af0..b3bc0 callers' decision to consume the node.
        """
        if (not cls._object_identity(current) or not cls._object_identity(slot)
                or saved is not None and not cls._object_identity(saved)
                or previous_index is not None and (type(previous_index) is not int
                                                    or not 0 <= previous_index < 2**31)
                or type(parse_result) is not int or not -2**31 <= parse_result < 2**31):
            raise ValueError('invalid FCC node')
        tree = slot if saved is None else saved
        failed = parse_result < 0
        return dict(tree=tree, index=previous_index if failed else parse_result,
                    error_exit=512 if failed else None, index_written=not failed,
                    current_candidate=not failed and tree == current,
                    hardware_feedback_verified=False)

    @classmethod
    def replay_late_signal(cls, *, captured, resident, bits, mask, posted, **cleanup):
        """Type 1 already copied before method 283. Model the first successful
        locked update at 66f8 only when the address still maps to a signal.
        Generation IDs are host evidence, absent from the two payload words.
        """
        row = cls.replay_smb_unregister(**cleanup)
        if (not cls._object_identity(captured) or type(posted) is not int or not 0 < posted < 2**32
                or (resident is None and (bits is not None or mask is not None))
                or (resident is not None and (not cls._object_identity(resident)
                    or captured[0] != resident[0]
                    or any(type(x) is not int or not 0 <= x < 2**32 for x in (bits, mask))))):
            raise ValueError('invalid late signal observation')
        updated = None if resident is None else bits | posted
        return dict(row, possible_bits=updated, stale=resident != captured,
                    wake_trap=updated is not None and bool(updated & mask),
                    callback_allowed=False)

    @classmethod
    def replay_charger_protocols(cls, *, prerequisite, project=None):
        """6854 and 6888 allow a nonempty cache on failure. The third
        lookup at 68d4 targets a separate slot and must return zero.
        """
        first = cls.replay_project_lookup(**prerequisite)
        if first['continues'] != (project is not None):
            raise ValueError('inconsistent protocol sequence')
        second = cls.replay_project_getters(**project) if project is not None else None
        return dict(first=first, project=second,
                    current_candidate=first['current_candidate'] and second['current_candidate'],
                    reload_verified=False)

    @classmethod
    def replay_tx_choice(cls, *, candidate, head):
        """20428 uses the pre-packet r0 for the fresh head's channel.
        Each observation is ((node address, generation), unsigned key).
        """
        for item in (candidate, head):
            if (type(item) is not tuple or len(item) != 2 or not cls._object_identity(item[0])
                    or type(item[1]) is not int or not 0 <= item[1] < 2**32):
                raise ValueError('invalid TX candidate')
        replaced = head[0][0] == candidate[0][0] and head[0] != candidate[0]
        selected = head if head[1] > candidate[1] else candidate
        return dict(selected=None if replaced else selected[0], reused_address=replaced,
                    dispatch_verified=False)

    @staticmethod
    def replay_control_retries(*, capacity, start, queue, passes):
        """1ab0 control list, stable ring, no interleaved producers.
        One pass per RX handoff. Each attempt gives fresh free space and
        a payload copy outcome, absent for a rejected header or no payload.
        """
        if (type(capacity) is not int or not 32 < capacity < 2**32 or capacity % 8
                or type(start) is not int or not 0 <= start < capacity or start % 8
                or type(queue) is not tuple or type(passes) is not tuple
                or any(type(n) is not int or not 0 <= n <= 0xffffffff-15 for n in queue)):
            raise ValueError('invalid control trace')
        cursor, index, minimum = start, 0, 0
        publications, recycled = [], []
        for attempts in passes:
            if type(attempts) is not tuple or not attempts or index == len(queue):
                raise ValueError('no control head')
            stopped = False
            # The peer cannot reclaim bytes written since the last 1b3c.
            maximum = capacity
            for event in attempts:
                if (stopped or index == len(queue) or type(event) is not tuple or len(event) != 2):
                    raise ValueError('unexpected control attempt')
                free, copied = event
                if type(free) is not int or not minimum <= free <= maximum or free % 8:
                    raise ValueError('invalid control space')
                length = queue[index]
                # 1ad4 passes align8(length + 8) to 33f5c, which adds 16.
                needed = ((length + 15) & ~7) + 16
                header = free >= needed
                if (header and length and type(copied) is not bool
                        or (not header or not length) and copied is not None):
                    raise ValueError('inconsistent control payload')
                stopped = not header or copied is False
                minimum = free
                if stopped:
                    continue  # 1b4c restores +140 on payload failure.
                used = 8 + ((length + 7) & ~7)
                cursor = (cursor + used) % capacity
                minimum -= used
                maximum -= used
                recycled.append(index)
                index += 1
            if not stopped and index != len(queue):
                raise ValueError('missing next control attempt')
            publications.append(cursor)
        return dict(publications=tuple(publications), recycled=tuple(recycled),
                    pending=queue[index:], peer_receipt_verified=False)

    @classmethod
    def replay_fcc_startup(cls, *, following, present, **node):
        """b277c path after a failed node parse, through 2b16c."""
        row = cls.replay_fcc_node(**node)
        if (row['error_exit'] is None or type(following) is not tuple or len(following) != 3
                or any(type(v) is not int or not 0 <= v <= 0xffff for v in following)
                or type(present) is not tuple or len(present) != 4
                or any(type(v) is not bool for v in present)):
            raise ValueError('invalid FCC failure path')
        status = row['error_exit']  # b2628 initializes the accumulator to zero.
        for value in following:
            status |= value
        return dict(row, combined=status, returned_word=status if all(present) else 512,
                    next_stage=False)

    @classmethod
    def replay_project_records(cls, *, records, expected, **protocols):
        """The protocol interface and its +aa20 backing pointer have distinct lifetimes."""
        row = cls.replay_charger_protocols(**protocols)
        reached = row['project'] is not None and row['project']['getters_reached']
        if (not cls._object_identity(expected) or type(records) is not tuple
                or len(records) != (3 if reached else 0)
                or any(not cls._object_identity(key) for key in records)):
            raise ValueError('invalid record reads')
        return dict(row, current_candidate=row['current_candidate'] and records == (expected,)*3,
                    snapshot_verified=False)

    @classmethod
    def replay_device7_pair(cls, *, owner, reads, tails):
        """A/B constructor order at 84954 and 84a00. None means the
        constructor has not reached its final +22 store at observation.
        """
        if (not cls._object_identity(owner) or type(reads) is not tuple or len(reads) != 2
                or any(not cls._object_identity(key) for key in reads)
                or type(tails) is not tuple or len(tails) != 2):
            raise ValueError('invalid device 7 observations')
        records, statuses = [], []
        for index, tail in enumerate(tails):
            if tail is None:
                records.append((False, 7, 52+index))
                statuses.append(None)
                continue
            if type(tail) is not tuple or len(tail) != 2:
                raise ValueError('invalid constructor observation')
            row = cls.replay_smb139x_ready(port=7, address=52+index,
                                          accumulated=tail[0], final=tail[1])
            records.append(row['record'])
            statuses.append(row['status'])
        return dict(records=tuple(records), statuses=tuple(statuses),
                    pair_candidate=reads == (owner, owner) and statuses == [0, 0],
                    independent_trip_verified=False, release_allowed=False)

    @classmethod
    def replay_wait_mask_clear(cls, *, waiting, resident, bits, mask, timeout):
        """Successful locked store at 3580 or 3694 after the final reload.
        The upper word is cleared even if the signal storage was recycled.
        """
        if (not cls._object_identity(waiting) or not cls._object_identity(resident)
                or waiting[0] != resident[0] or type(timeout) is not bool
                or any(type(v) is not int or not 0 <= v < 2**32 for v in (bits, mask))):
            raise ValueError('invalid wait mask observation')
        return dict(site=0x3694 if timeout else 0x3580, remaining_bits=bits, remaining_mask=0,
                    stale_clear=waiting != resident, lost_new_mask=waiting != resident and mask != 0,
                    drain_verified=False)

    @classmethod
    def replay_resume_capture(cls, *, outgoing, selected, at_load, at_jump):
        """Non-null incoming thread, comparing register capture with host
        lifetime observations. Pointer equality selects 2be4 before unlock.
        """
        if (not cls._object_identity(selected)
                or outgoing is not None and not cls._object_identity(outgoing)
                or any(k is not None and (not cls._object_identity(k) or k[0] != selected[0])
                       for k in (at_load, at_jump))):
            raise ValueError('invalid resume trace')
        same_address = outgoing is not None and outgoing[0] == selected[0]
        site = 0x2c08 if same_address else 0x2c44 if outgoing is None else 0x2af8
        stale = same_address and outgoing != selected or at_load != selected or at_jump != selected
        return dict(load_site=site, capture_before_unlock=not same_address,
                    stale=stale, reclamation_verified=False, execution_verified=False)

    @classmethod
    def replay_rx_slot(cls, *, instance, occupied, vector, hook_status):
        """Single interrupt in the b9+11ee44 table branch, after range checks.
        11eefc publishes before the sentinel test and the registration call.
        """
        if (not cls._object_identity(instance)
                or occupied is not None and not cls._object_identity(occupied)
                or type(vector) is not int or not 0 <= vector < 2**32):
            raise ValueError('invalid RX registration')
        called = occupied is None and vector != 65535
        if ((type(hook_status) is not int or not -2**31 <= hook_status < 2**31)
                if called else hook_status is not None):
            raise ValueError('invalid RX hook result')
        if occupied is not None:
            status = -4
        elif not called:
            status = -7
        else:
            status = -1 if hook_status else 0
        return dict(status=status, slot_after=occupied or instance,
                    published_before_failure=occupied is None and status != 0,
                    callback_verified=False, drain_verified=False)

    @classmethod
    def replay_tx_handoff(cls, *, appended, inspected, published, descriptor, head, retained):
        """1f208, 1f23c and 1f254 reload channel +72 under the outer lock.
        Firmware compares descriptor addresses. Epochs are host observations.
        """
        if (not all(cls._object_identity(key) for key in (appended, inspected, descriptor))
                or head is not None and not cls._object_identity(head)):
            raise ValueError('invalid TX handoff')
        insert = head is not None and head[0] == descriptor[0]
        if (not cls._object_identity(published) if insert else published is not None):
            raise ValueError('unexpected channel publication')
        if type(retained) is not bool or (retained and not insert):
            raise ValueError('invalid channel reference')
        # 1f254 proceeds even if 1a55c did not increment +212.
        return dict(insert=insert, same_list=appended == inspected, retained=retained,
                    candidate=retained and descriptor == head and appended == inspected == published,
                    exclusion_verified=False)

    @classmethod
    def replay_device7_exit(cls, *, bind_status, third_status, mode_status, **pair):
        """84750 A/B normal return. Both +22 flags gate +176 independently
        of accumulated errors. Slot 2 is initialized after the pair.
        """
        row = cls.replay_device7_pair(**pair)
        if None in row['statuses']:
            raise ValueError('unfinished constructor')
        statuses = list(row['statuses']) + [bind_status, third_status, mode_status]
        if any(type(code) is not int or not -32768 <= code <= 65535 for code in statuses):
            raise ValueError('invalid device 7 exit')
        aggregate = 0
        for code in statuses:
            aggregate |= code & 0xffff
        return dict(row, aggregate=aggregate, returned=0, error_hidden=bool(aggregate),
                    startup_candidate=row['pair_candidate'] and not aggregate,
                    rollback_verified=False)

    @classmethod
    def replay_fcc_failure_exit(cls, *, stage_status, **failure):
        """25fec overwrites the FCC startup result on normal return."""
        if type(stage_status) is not int or not -2**31 <= stage_status < 2**31:
            raise ValueError('invalid following stage result')
        row = cls.replay_fcc_startup(**failure)
        return dict(row, skipped_2aa50=True, entered_17e2ac=True,
                    wrapper_result=int(stage_status == 0), startup_verified=False)

    @classmethod
    def replay_wireless_error_work(cls, *, owner, captures, stopped, drained, empty=False):
        """Error work loads the child and its +16 object again after detaching entries.
        Each capture is (parent, child, lock owner), or None after removal.
        """
        if (not cls._object_identity(owner) or type(empty) is not bool or type(captures) is not tuple
                or len(captures) != (2 if empty else 3)
                or type(stopped) is not bool or type(drained) is not bool):
            raise ValueError('invalid wireless work')
        for sample in captures:
            if sample is not None and (type(sample) is not tuple or len(sample) != 3
                                       or not all(cls._object_identity(k) for k in sample)):
                raise ValueError('invalid wireless object chain')
        # 87684 jumps directly to 876ac on an empty list.
        first, middle, last = captures[0], captures[1], captures[-1]
        stable = first is not None and first[0] == owner and first == middle == last
        return dict(stable_chain=stable, matching_lock=first is not None and last is not None
                    and first[2] == last[2], teardown_candidate=stable and stopped and drained,
                    release_allowed=False)

    @classmethod
    def replay_wait_reentry(cls, *, waiting, resident, mask):
        """34f0 diverts a nonzero high word to 3590 before the mask store.
        Stop at the observed diagnostic path without assuming trap return.
        """
        if (not cls._object_identity(waiting) or not cls._object_identity(resident)
                or waiting[0] != resident[0] or type(mask) is not int or not 0 <= mask < 2**32):
            raise ValueError('invalid reentry state')
        return dict(diagnostic=0x10394 if mask else None,
                    wait_candidate=not mask and waiting == resident,
                    displaced=waiting != resident, drain_verified=False)

    @classmethod
    def replay_context_put(cls, *, first, second, flags, reread):
        """5ad0 decrements two words separately. 5b08 tests equality, not zero."""
        if (type(flags) is not int or not 0 <= flags <= 255
                or type(reread) is not tuple or len(reread) != 2
                or any(type(n) is not int or not 0 <= n < 2**32 for n in (first, second, *reread))):
            raise ValueError('invalid reference observation')
        dec_second = bool(flags & 4)
        expected = ((first - 1) & 0xffffffff, (second - int(dec_second)) & 0xffffffff)
        return dict(expected=expected, changed=reread != expected,
                    wrapped=first == 0 or (dec_second and second == 0),
                    equal=reread[0] == reread[1], release_verified=False)

    @classmethod
    def replay_project_update(cls, *, allocated, queried, previous, install_status):
        """OplusProject record 135, successful allocation and copy path only.
        The later query is independent of the destination used at 204c.
        """
        if (not cls._object_identity(allocated)
                or queried is not None and not cls._object_identity(queried)):
            raise ValueError('invalid project update')
        row = cls.replay_project_record(previous=previous, current=queried,
                                        publication_status=int(queried is None), install_status=install_status)
        return dict(row, same_destination=allocated == queried,
                    update_candidate=row['query_candidate'] and allocated == queried,
                    contents_verified=False)

    @classmethod
    def replay_rx_cleanup(cls, *, diagnostic_returned, service_present=True, **registration):
        """Last instance of the 11ee44 branch. A failed hook reaches a
        diagnostic at 926f4. Only missing service returns zero at 926a8.
        """
        if type(service_present) is not bool:
            raise ValueError('invalid service observation')
        if not service_present:
            if registration or diagnostic_returned is not None:
                raise ValueError('unexpected diagnostic without service')
            return dict(helper_result=0, descriptor_cleared=True, loop_result=0,
                        slot_cleanup_verified=False)
        row = cls.replay_rx_slot(**registration)
        failed = row['status'] != 0
        if (type(diagnostic_returned) is not bool if failed else diagnostic_returned is not None):
            raise ValueError('invalid RX diagnostic observation')
        return dict(row, descriptor_cleared=False,
                    helper_result=None if failed and not diagnostic_returned else 1,
                    loop_result=None if failed and not diagnostic_returned else 0,
                    slot_cleanup_verified=False)

    @classmethod
    def replay_tx_put(cls, *, remaining, count, tag_valid, acquired, released):
        """Normal 204d8 dequeue branch. Keep the +212 observation separate
        from proof that a matching reference was acquired at 1f24c.
        """
        if (any(type(n) is not int or not 0 <= n < 2**32 for n in (remaining, count))
                or type(tag_valid) is not bool or not cls._object_identity(released)
                or acquired is not None and not cls._object_identity(acquired)):
            raise ValueError('invalid channel put')
        put = remaining == 0
        diagnostic = put and (not count or not tag_valid)
        after = None if diagnostic else count - int(put)
        return dict(put=put, diagnostic=diagnostic, after=after,
                    last_put=put and after == 0,
                    matched=put and not diagnostic and acquired == released,
                    reclamation_verified=False)

    @classmethod
    def replay_device7_binding(cls, *, selector, write_status, **pair):
        """Roles 4 and 5 with the 1f2fb0 and 1f4d30 slots intact.
        1f5c50 selects on byte zero of the second record, not its +5
        address. No bus transaction is performed by this replay.
        """
        if type(selector) is not int or not 0 <= selector <= 255:
            raise ValueError('invalid pair selector')
        write = {53: (0x2637, 32), 57: (0x2652, 2), 89: (0x2352, 2)}.get(selector)
        if write is None:
            if write_status is not None:
                raise ValueError('unexpected pair write')
        elif type(write_status) is not int or not -32768 <= write_status <= 65535:
            raise ValueError('missing pair result')
        row = cls.replay_device7_exit(bind_status=write_status or 0, mode_status=0, **pair)
        return dict(row, pair_write=write, links_stored=True,
                    configuration_candidate=write is not None and row['startup_candidate'],
                    third_reset_verified=False)

    @classmethod
    def replay_smem_record(cls, *, allocated, queried, length, previous, install_status):
        """SmemDxe normal returns. Null allocation stops the host trace
        before the copy. Query status zero also permits a null output.
        """
        if allocated is None:
            if (queried is not None or length is not None or install_status is not None
                    or previous is not None and not cls._object_identity(previous)):
                raise ValueError('unexpected observation after null allocation')
            return dict(copy_candidate=False, pointer=previous, update_candidate=False,
                        contents_verified=False)
        if (not cls._object_identity(allocated)
                or queried is not None and not cls._object_identity(queried)
                or length is not None and (type(length) is not int or not 0 <= length < 2**32)):
            raise ValueError('invalid SMEM result')
        # 206c takes the zero-status branch even when the pointer is null.
        row = cls.replay_project_record(previous=previous, current=queried,
                                        publication_status=0, install_status=install_status)
        candidate = row['query_candidate'] and allocated == queried and length is not None and length >= 100
        return dict(row, copy_candidate=True, update_candidate=candidate, contents_verified=False)

    @staticmethod
    def replay_interrupt_mapping(*, previous, page, map_status, unmap_status=None):
        """Record 8 with a non-null handle at 1326c. Observe the slot
        independently of whether a mapping is usable by the interrupt code.
        """
        words = (previous, page, map_status)
        if unmap_status is not None:
            words += (unmap_status,)
        if any(type(n) is not int or not 0 <= n < 2**32 for n in words) or previous & 4095:
            raise ValueError('invalid interrupt mapping')
        published = previous if map_status else (page << 12) & 0xffffffff
        return dict(published=published, stale=bool(previous and map_status),
                    after=0 if unmap_status == 0 else published,
                    handle_retained=unmap_status != 0, base_verified=False)

    @staticmethod
    def replay_wait_diagnostic_return(post_trap):
        """Optional normal return to 35a0. 3678 stores the incoming r0
        in the same packet that sets the wrapper return value to zero.
        """
        if post_trap is None:
            return dict(wrapper=None, output=None, bit0=None)
        if type(post_trap) is not int or not 0 <= post_trap < 2**32:
            raise ValueError('invalid wait diagnostic result')
        return dict(wrapper=0, output=post_trap, bit0=bool(post_trap & 1))

    @classmethod
    def replay_glink_unregister(cls, slots, results, *, expected, in_flight):
        """b9+11efa4 table branch after bounds checks. Each slot is the
        observed callback owner and generation. The binary checks presence,
        while the HAL also compares identity and outstanding callbacks.
        """
        if (type(slots) is not tuple or not slots or type(results) is not tuple
                or type(expected) is not tuple or len(expected) != len(slots)
                or any(not cls._object_identity(x) for x in expected)
                or any(x is not None and not cls._object_identity(x) for x in slots)
                or type(in_flight) is not int or in_flight < 0):
            raise ValueError('invalid callback range')
        status = -5 if None in slots else 0
        cleared = calls = 0
        if status == 0:
            for result in results:
                if (calls == len(slots) or status or type(result) is not int
                        or not -2**31 <= result < 2**31):
                    raise ValueError('unexpected unregister result')
                calls += 1
                if result:
                    status = -1
                else:
                    cleared += 1
        if calls != len(results) or not status and calls != len(slots):
            raise ValueError('unregister trace length')
        return dict(status=status, slots_after=(None,) * cleared + slots[cleared:],
                    cleared=cleared, identity_match=slots == expected,
                    reuse_candidate=status == 0 and slots == expected and not in_flight,
                    drain_verified=False)

    @staticmethod
    def replay_smem_backend(*, version, ready, item_limit, state, allocate, lookup):
        """SmemDxe 34d674 initial setup, then normal item 135 access.
        Slots describe runtime observations, not file-backed pointers.
        """
        if (any(type(n) is not int or not 0 <= n < 2**32 for n in (version, ready, state))
                or type(item_limit) is not int or not 0 <= item_limit <= 65535
                or type(allocate) is not bool or type(lookup) is not bool):
            raise ValueError('invalid SMEM backend')
        table = None if ready != 1 else (0x60d0 if version >> 16 == 11 else 0x6208)
        valid = table is not None and state == 3 and item_limit > 135
        return dict(table=table, allocate_candidate=valid and allocate,
                    lookup_candidate=valid and lookup, contents_verified=False)

    @staticmethod
    def replay_xbl_entry(record, index):
        """49438 reads a patched 392-byte copy. Reject offsets beyond
        that copy even if the supplied entry count would allow the access.
        """
        if (type(record) is not bytes or len(record) != 392
                or type(index) is not int or not 0 <= index < 2**64):
            raise ValueError('invalid XBL handoff')
        def word(offset, size):
            return int.from_bytes(record[offset:offset+size], 'little')

        count = word(4, 4)
        start = index * 24
        within = start + 24 < len(record)
        initialized = word(0, 4) >= 0x20000
        accepted = (initialized and index < count and within
                    and record[start+24] != 0)
        length = min(word(256, 8), 5120) if initialized else 0
        source = word(start+16, 8) if accepted else None
        # 49420 replaces +232. 49424 terminates at end - 1. Do not
        # dereference the supplied address or index before the buffer.
        value = source
        if index == 9:
            value = 0x148f1a58 if source and length else None
        return dict(value=value, source_value=source, within_copy=within, copied_length=length,
                    terminator_offset=length - 1 if initialized else None,
                    project_link_verified=False)

    @staticmethod
    def replay_smem_existing(*, length, flags, offset, capacity):
        """Version 11 only, existing active entry 135 at 34dc70. Length
        from lookup alone does not establish successful allocation reuse.
        """
        if any(type(n) is not int or not 0 <= n < 2**32
               for n in (length, flags, offset, capacity)):
            raise ValueError('invalid SMEM descriptor')
        return dict(reuse_candidate=length == 104 and flags <= 3 and offset + length <= capacity,
                    lookup_length=length if flags <= 3 else 0,
                    span_valid=offset + length <= capacity,
                    contents_verified=False)

    @classmethod
    def replay_pair_feedback(cls, *, sample, **pair):
        """Only a separate, successful post-write sample can corroborate
        the mask. A read-modify-write preimage is never such a sample.
        """
        row = cls.replay_device7_binding(**pair)
        return cls._match_pair_sample(row, sample, pair['owner'])

    @classmethod
    def _match_pair_sample(cls, row, sample, current_owner):
        matches = False
        if sample is not None:
            if type(sample) is not tuple or len(sample) != 5:
                raise ValueError('invalid pair sample')
            owner, register, phase, status, value = sample
            if (not cls._object_identity(owner) or type(register) is not int
                    or not 0 <= register <= 65535 or phase not in ('before', 'after')
                    or type(status) is not int or not -32768 <= status <= 65535
                    or type(value) is not int or not 0 <= value <= 255):
                raise ValueError('invalid pair sample fields')
            if row['configuration_candidate']:
                target, mask = row['pair_write']
                matches = (owner == current_owner and register == target and phase == 'after'
                           and status == 0 and value & mask == mask)
        return dict(row, mask_corroborated=matches, hardware_verified=False)

    @classmethod
    def replay_resume_result(cls, *, trapped, resumed, trap_pc, continuation, saved_r0):
        """Conditional b4+193c restore. Track a context by address AND
        generation because +184 doubles as the b3 free-list node.
        """
        if (not cls._object_identity(trapped) or not cls._object_identity(resumed)
                or type(trap_pc) is not int or trap_pc not in (0x600102a8, 0x600102b4)
                or type(continuation) is not int or type(saved_r0) is not int
                or not 0 <= saved_r0 < 2**32):
            raise ValueError('invalid trap restore')
        selected = trapped == resumed and continuation == trap_pc + 4
        row = cls.replay_wait_diagnostic_return(saved_r0 if selected else None)
        return dict(row, selected=selected, trap_return_verified=False)

    @classmethod
    def replay_glink_client_remove(cls, *, method, owner, slots, results, in_flight):
        """One matched client record, stable list links and normal returns.
        b9+1db41c and 1db598 unlink even after a failed table operation.
        The retry prediction covers only the same range's occupancy check.
        """
        if (type(method) is not int or method not in (257, 259)
                or not cls._object_identity(owner) or type(slots) is not tuple):
            raise ValueError('invalid GLINK client removal')
        row = cls.replay_glink_unregister(slots, results, expected=(owner,) * len(slots),
                                          in_flight=in_flight)
        remaining = row['slots_after']
        return dict(row, record_unlinked=True, release_requested=True,
                    forwarded_status=row['status'] if method == 259 else None,
                    stale_arguments=tuple(i for i, key in enumerate(remaining) if key == owner),
                    retry_preflight=-4 if any(remaining) else 0)

    @staticmethod
    def replay_smem_alternate(*, cursor, limit, lookup_status, existing=None):
        """Item 135 on the +6208 default partition, flags zero. Inputs are
        offsets after initialization. Stop on inverted bounds in host replay.
        """
        if (any(type(n) is not int or not 0 <= n < 2**32 for n in (cursor, limit))
                or type(lookup_status) is not int or lookup_status not in (0, -2, -3, -4)
                or (lookup_status == 0) != (existing is not None)):
            raise ValueError('invalid alternate SMEM observation')
        if existing is not None:
            if (type(existing) is not tuple or len(existing) != 2
                    or any(type(n) is not int or not 0 <= n < 2**32 for n in existing)):
                raise ValueError('invalid SMEM lookup')
            offset, length = existing
            # 34e3cc compares the returned aligned length to 104.
            status = 0 if length == 104 else -6
            return dict(status=status, cursor=cursor, created=False,
                        candidate=status == 0 and offset + length <= cursor <= limit,
                        contents_verified=False)
        # 34e33c branches on zero only. Nonzero does not establish absence.
        room = cursor <= limit and limit - cursor >= 120
        return dict(status=(0 if room else -3) if cursor <= limit else None,
                    cursor=cursor + 120 if room else cursor, created=room,
                    candidate=room and lookup_status == -4, contents_verified=False)

    @staticmethod
    def replay_context_save(*, gate, ssr, flags, r0, r1):
        """Conditional b4+1640 vector only. A save does not establish
        that trap 39 selected this vector or restored this same object.
        """
        if (any(type(n) is not int or not 0 <= n < 2**32 for n in (gate, ssr, r0, r1))
                or type(flags) is not int or not 0 <= flags <= 65535):
            raise ValueError('invalid context observation')
        if not gate & 128:
            path = 'disabled'
        elif ssr & 255:
            path = 'redirect'
        elif not flags & 128:
            path = 'short_return'
        else:
            path = 'save'
        saved = path == 'save'
        return dict(path=path, pair_at_184=(r1 << 32 | r0) if saved else None,
                    target_at_256=0xfe0018c4 if saved else None, restore_verified=False)

    @staticmethod
    def replay_test_common_dispatch(*, kind, first_handle, second_handle, first_gate, second_gate):
        """Normal path after 22b9c, with stable kind. Handle and global
        gate are reloaded before the second indirect dispatch.
        """
        if (type(kind) is not int or not 0 <= kind < 2**32
                or any(type(n) is not int or not 0 <= n < 2**32
                       for n in (first_handle, second_handle, first_gate, second_gate))):
            raise ValueError('invalid TEST_COMMON observations')
        eligible = kind in (1, 3, 4)
        return dict(slot0=eligible and first_handle != 0 and first_gate == 0,
                    slot8=eligible and second_handle != 0 and second_gate == 0,
                    handle_changed=first_handle != second_handle, fcc_enabled_verified=False)

    @classmethod
    def replay_glink_client_register(cls, *, owner, slots, attempts):
        """Method 258, one contiguous range after allocation. 11eea0
        checks every slot before any write. 1db3cc drops the client
        record on failure without undoing the already published prefix.
        """
        if (not cls._object_identity(owner) or type(slots) is not tuple or not slots
                or any(key is not None and not cls._object_identity(key) for key in slots)
                or type(attempts) is not tuple):
            raise ValueError('invalid GLINK client registration')
        status = -4 if any(slots) else 0
        published = 0
        for attempt in attempts:
            if (status or published >= len(slots) or type(attempt) is not tuple
                    or len(attempt) != 2):
                raise ValueError('unexpected GLINK hook')
            vector, result = attempt
            row = cls.replay_rx_slot(instance=owner, occupied=None, vector=vector, hook_status=result)
            published += 1
            status = row['status']
        if not status and published != len(slots):
            raise ValueError('incomplete GLINK hook trace')
        return dict(status=status, record_unlinked=status != 0,
                    slots_after=(owner,) * published + slots[published:],
                    published=published, drain_verified=False)

    @classmethod
    def replay_glink_snapshot(cls, *, function_owner, argument_owner, live_owner,
                              release_requested, returned, republished):
        """Type-zero b15+7e64/7e6c loads are separate. A same-address
        registration must not validate an earlier captured argument.
        """
        if (any(not cls._object_identity(key) for key in (function_owner, argument_owner))
                or live_owner is not None and not cls._object_identity(live_owner)
                or any(type(v) is not bool for v in (release_requested, returned, republished))):
            raise ValueError('invalid GLINK snapshot')
        mixed = function_owner != argument_owner
        recycled = (live_owner is not None and argument_owner != live_owner
                    and argument_owner[0] == live_owner[0])
        candidate = (not mixed and live_owner == argument_owner and not release_requested
                     and not returned and not republished)
        return dict(mixed=mixed, recycled=recycled, dispatch_candidate=candidate,
                    release_confirmed=False, drain_verified=False)

    @staticmethod
    def replay_smem_frontiers(*, size, skew, low, high, low_limit, high_limit,
                              alignment, reverse):
        """Host-side check of a new item 135 after lookup miss. Offsets
        +16/+20 are byte cursors, +24/+28 are page boundaries. Keep the
        unwrapped arithmetic so invalid descriptor values never authorize reuse.
        """
        if (any(type(x) is not int or not 0 <= x < 2**32
                for x in (size, skew, low, high, low_limit, high_limit, alignment))
                or type(reverse) is not bool or skew >= 4096 or not alignment):
            raise ValueError('invalid SMEM frontier')
        if not 32 <= low <= low_limit <= high_limit <= high <= size:
            raise ValueError('inconsistent SMEM bounds')

        def rounded(value, unit):
            return (value + unit - 1) // unit * unit

        header = rounded(16, alignment) if reverse else 16
        payload = rounded(100, alignment) if reverse else 104
        needed = header + payload
        room = high - low_limit if reverse else high_limit - low
        valid = (needed <= room and header - 16 <= 65535 and payload - 100 <= 65535)
        start = None
        if valid and reverse:
            next_high = high - needed
            gap = high_limit - next_high
            if gap > 0:
                high_limit -= rounded(gap + ((skew + next_high) & 4095), 4096)
            high = start = next_high
        elif valid:
            start = low + header
            low += needed
            gap = low - low_limit
            if gap > 0:
                low_limit += rounded(gap + ((skew + low_limit) & 4095), 4096)
        valid = valid and low <= low_limit <= high_limit <= high
        return dict(needed=needed, low=low, high=high, low_limit=low_limit,
                    high_limit=high_limit, offset=start if valid else None,
                    candidate=valid, contents_verified=False)

    @classmethod
    def replay_pair_block(cls, *, request, response, address, length, payload, sample_owner, phase,
                          status, **pair):
        """Observe an already decoded block only. Require request and reply
        generations and the 284-byte envelope's 28-byte prefix to agree.
        """
        if (not cls._object_identity(request) or not cls._object_identity(response)
                or not cls._object_identity(sample_owner) or type(payload) is not bytes
                or type(length) is not int or not 1 <= length <= 256 or len(payload) > length
                or type(address) is not int or not 0 <= address < 65536
                or address + length > 65536
                or type(status) is not int or not -32768 <= status <= 65535
                or phase not in ('before', 'after')):
            raise ValueError('invalid block observation')
        row = cls.replay_device7_binding(**pair)
        write = row['pair_write']
        covered = write is not None and address <= write[0] < address + len(payload)
        sample = None
        if covered and request == response and status == 0 and len(payload) == length:
            sample = (sample_owner, write[0], phase, status, payload[write[0] - address])
        return dict(cls._match_pair_sample(row, sample, pair['owner']), covered=covered)

    @staticmethod
    def replay_common_object(*, kind, allocation_ok, init_ok):
        """Fresh named object on the b17+226dc path. Kinds 1, 3 and 4
        map to constructor arguments 0, 2 and 0. Argument 1 selects stubs.
        """
        if (type(kind) is not int or kind not in (1, 3, 4)
                or type(allocation_ok) is not bool
                or (type(init_ok) is not bool if allocation_ok else init_ok is not None)):
            raise ValueError('invalid synchronization object')
        active = allocation_ok and init_ok
        return dict(argument=2 if kind == 3 else 0, table=0x602f7318 if active else None,
                    slots=(0x60008134, 0x6000846c) if active else None,
                    lock_held_verified=False, fcc_enabled_verified=False)

    @classmethod
    def replay_p9415_cancel_window(cls, *, owner, executing, requeued, check_pending,
                                   connect_returned):
        """23287c waits for +270, then 23289c tries to queue it again.
        A rejected queue attempt alone says nothing about existing work.
        """
        if (not cls._object_identity(owner) or not cls._object_identity(executing)
                or any(type(x) is not bool for x in (requeued, check_pending, connect_returned))):
            raise ValueError('invalid wireless cancel window')
        pending = []
        if not connect_returned:
            pending.append(0x1e8)
        if requeued:
            pending.append(0x270)
        if check_pending:
            pending.append(0x2f8)
        return dict(same_generation=owner == executing, observed_pending=tuple(pending),
                    work_drain_verified=False, release_allowed=False)

    @staticmethod
    def replay_glink_wait(*, selector_status, operation19):
        """b9+88568 only runs on the named-object branch after 263 and 262."""
        def status(n):
            return type(n) is int and -(1 << 31) <= n < (1 << 31)

        if not status(selector_status) or (operation19 is not None if selector_status
                                           else not status(operation19)):
            raise ValueError('invalid GLINK wait sequence')
        return dict(result=selector_status or (0 if operation19 == 30 else operation19),
                    output_written=operation19 == 0, callback_drain_verified=False)

    @staticmethod
    def replay_thread_flags(*, state37, flags, argument):
        """Inside b3+3e4c. The +40 store shares a packet with the mask test."""
        if any(type(n) is not int or not 0 <= n < limit for n, limit in
               ((state37, 256), (flags, 65536), (argument, 2**32))):
            raise ValueError('invalid thread flags')
        stored = bool(state37 & flags & 1)
        if stored:
            flags = (flags & ~1) | (128 if argument else 0)
        return dict(flags=flags, stored=stored, check_next=stored and not flags & 70,
                    trap39_verified=False)

    @classmethod
    def replay_pair_reply(cls, *, signal, previous, **block):
        """Synthetic opcode 55 reuse. Count untouched bytes but never
        forward them to the pair reader, even on a short successful copy.
        """
        if (type(signal) is not int or signal <= 0 or signal & ~21
                or type(previous) is not bytes or len(previous) > 256):
            raise ValueError('invalid reply history')
        action = 'dispatch' if signal == 1 else 'exit' if signal == 16 else 'loop'
        if action != 'dispatch':
            if block:
                raise ValueError('no dequeue for this signal')
            return dict(action=action, pair=None, retained=len(previous), envelope=None)
        row = cls.replay_pair_block(**block)
        copied = 0 if block['status'] else len(block['payload'])
        return dict(action=action, pair=row, retained=max(0, len(previous) - copied),
                    envelope=284)

    @staticmethod
    def replay_smem_regions(*, base, capacity, entries):
        """Decoded v1 TOC observations (34e80c). Build a fresh slot map.
        Reject ambiguous slots and intersecting spans in the host checker.
        """
        if (type(base) is not int or type(capacity) is not int or not 4096 < capacity < 2**32
                or base < 0 or base + capacity > 2**64
                or type(entries) is not tuple or len(entries) > 20):
            raise ValueError('invalid SMEM directory')
        slots = {}
        seen = set()
        spans = []
        for entry in entries:
            if (type(entry) is not tuple or len(entry) != 8
                    or any(type(n) is not int or not 0 <= n < 2**32 for n in entry[:7])
                    or max(entry[:2]) > 65535 or type(entry[7]) is not int):
                raise ValueError('invalid SMEM entry')
            first, second, offset, size, unit, magic, declared, probe = entry
            if first == second == 0xfffe:
                slot = 0
            elif first and second or max(first, second) > 22:
                continue
            else:
                slot = first or second
            if not size:
                continue
            end = offset + size
            if (not offset or end > capacity - 4096 or (base + offset) % 4096
                    or magic != 0x54525024):
                raise ValueError('invalid region span or header')
            # Even a skipped size mismatch can leave an earlier descriptor active.
            if slot in seen:
                raise ValueError('duplicate SMEM slot')
            seen.add(slot)
            if declared != size:
                continue
            low_limit = ((offset & 4095) + 0x101f) & 0x3000
            if (not unit or low_limit > size or probe not in (0, -4)
                    or any(offset < hi and lo < end for lo, hi in spans)):
                raise ValueError('ambiguous or unusable SMEM region')
            spans.append((offset, end))
            slots[slot] = dict(size=size, skew=offset & 4095, low=32, high=size,
                               low_limit=low_limit, high_limit=size, alignment=unit)
        return slots

    @classmethod
    def replay_p9415_init(cls, *, owner, reloaded, connect, event):
        """232d98 and 232db0 use separate loads. Neither result controls w0."""
        if (not cls._object_identity(owner) or not cls._object_identity(reloaded)
                or type(connect) is not bool or type(event) is not bool):
            raise ValueError('invalid wireless init sequence')
        accepted = tuple((key, offset) for key, offset, ok in
                         ((owner, 0x1e8, connect), (reloaded, 0x160, event)) if ok)
        return dict(result=0, accepted=accepted, same_generation=owner == reloaded,
                    work_drain_verified=False)

    @classmethod
    def replay_glink_join(cls, *, target, caller, flags40, same_owner, terminal,
                          waiting, state37):
        """Operation 19 after selector 2 succeeded. No invented result for a live waiter."""
        if (not cls._object_identity(caller)
                or (target is not None and not cls._object_identity(target))
                or any(type(x) is not bool for x in (same_owner, terminal, waiting))
                or type(flags40) is not int or not 0 <= flags40 <= 65535
                or type(state37) is not int or not 0 <= state37 <= 255):
            raise ValueError('invalid thread lookup')
        if target is None or flags40 & 2:
            status = 30
        elif target == caller:
            status = 4
        elif not same_owner:
            status = 13
        elif terminal:
            status = 0
        elif waiting or state37 & 192 == 128:
            status = 4
        else:
            return dict(operation19=None, result=None, output_written=False,
                        callback_drain_verified=False)
        return dict(cls.replay_glink_wait(selector_status=0, operation19=status),
                    operation19=status)

    @staticmethod
    def replay_cfg_mapping(*, cfgbase, descriptor, virtual, physical_word):
        """b3+131f8 through 13210. Physical data is a supplied observation only."""
        if any(type(x) is not int or not 0 <= x < 2**32
               for x in (cfgbase, descriptor, virtual, physical_word)):
            raise ValueError('invalid mapping observation')
        if not virtual:
            return None
        return dict(read_operands=(descriptor & 65535, (cfgbase << 5) & 0xffffffff),
                    lookup_args=(virtual >> 12, (physical_word << 4) & 0xffffffff),
                    mapping_verified=False)

    @classmethod
    def replay_p9415_pending(cls, *, owner, reloaded, connect_word, event_word):
        """Use the old values from successful pending-bit atomics, not failed attempts."""
        if any(type(x) is not int or not 0 <= x < 2**64 for x in (connect_word, event_word)):
            raise ValueError('invalid pending snapshot')
        row = cls.replay_p9415_init(owner=owner, reloaded=reloaded,
                                    connect=not connect_word & 1, event=not event_word & 1)
        return dict(row, pending_words=(connect_word | 1, event_word | 1))

    @classmethod
    def replay_debug_reply(cls, *, frame, request, response, bus, slave, address, remaining):
        """Inspect one captured pmic_glink_debug_read_regs chunk. Generations
        are external observations. A matching wire header cannot establish them.
        """
        if (type(frame) is not bytes or len(frame) != 284
                or not cls._object_identity(request) or not cls._object_identity(response)
                or any(type(n) is not int or not 0 <= n < bound for n, bound in
                       ((bus, 2**32), (slave, 256), (address, 65536), (remaining, 2**64)))
                or not remaining):
            raise ValueError('invalid debug reply trace')
        owner, kind, opcode, route, sid, reg, length = struct.unpack_from('<7I', frame)
        chunk = min(remaining, 256 - (address & 255))
        # 5c8 checks envelope size, 5d4 rejects signed-negative lengths.
        # 870 compares only the length after the shared completion.
        length_match = opcode == 55 and length == chunk
        header_match = (owner, kind, route, sid, reg) == (32783, 1, bus, slave, address)
        known_route = (bus, slave) in ((0, 7), (0x107, 0x68), (0x107, 0x69))
        accepted = known_route and length_match and header_match and response == request
        return dict(chunk=chunk, length_match=length_match, header_match=header_match,
                    payload=frame[28:28+chunk] if accepted else None,
                    hardware_verified=False)

    @classmethod
    def replay_debug_wait(cls, *, request, opcode, notifications, previous=None, **route):
        """One post-reset wait, including callbacks delivered before the waiter runs.
        +64 counts both opcodes. Only a read refreshes +96. Origin is supplied
        by the replay harness, never inferred from an identical wire header.
        """
        def validate(event):
            if (type(event) is not tuple or len(event) != 2
                    or not cls._object_identity(event[0]) or type(event[1]) is not bytes
                    or len(event[1]) < 12):
                raise ValueError('invalid debug notification')
            return struct.unpack_from('<I', event[1], 8)[0]

        def caches(frame):
            return len(frame) == 284 and struct.unpack_from('<i', frame, 24)[0] >= 0

        if (type(opcode) is not int or opcode not in (55, 56)
                or not cls._object_identity(request) or type(notifications) is not tuple):
            raise ValueError('invalid debug wait')
        if previous is not None and (validate(previous) != 55 or not caches(previous[1])):
            raise ValueError('invalid previous read')
        cache = previous
        completions = 0
        matched = False
        for event in notifications:
            code = validate(event)
            origin, frame = event
            if code == 55 and caches(frame):
                cache = event
            elif code != 56 or len(frame) != 16 or struct.unpack_from('<I', frame, 12)[0]:
                continue
            completions += 1
            matched = (code == opcode and origin == request
                       and struct.unpack_from('<II', frame) == (32783, 1))
        unique = completions == 1 and matched
        payload = None
        length_match = False
        if opcode == 55 and cache is not None and completions:
            row = cls.replay_debug_reply(frame=cache[1], request=request,
                                         response=cache[0], **route)
            length_match = row['length_match']
            if unique:
                payload = row['payload']
        return dict(completions=completions, unique_match=unique, length_match=length_match,
                    payload=payload, hardware_verified=False)

    @classmethod
    def replay_operation5(cls, *, owner, state, nodes, progress=None):
        """Replay the b3+6540 traversal. A node is (identity, dispatch_gate).
        Preserve the cursor after each eighth dispatched call. The extra owner
        generation belongs to the host trace, not the two saved firmware words.
        """
        if (not cls._object_identity(owner) or type(state) is not int or state not in (4, 5)
                or type(nodes) is not tuple
                or any(type(n) is not tuple or len(n) != 2 or not cls._object_identity(n[0])
                       or type(n[1]) is not bool for n in nodes)):
            raise ValueError('invalid operation 5 list')
        positions = {node: i for i, (node, _) in enumerate(nodes)}
        if len(positions) != len(nodes):
            raise ValueError('repeated list node')
        count = start = 0
        if state == 5:
            if (type(progress) is not tuple or len(progress) != 3
                    or not cls._object_identity(progress[0]) or progress[0] != owner
                    or type(progress[1]) is not int or not 0 < progress[1] < 2**32
                    or progress[1] % 8):
                raise ValueError('invalid operation 5 checkpoint')
            _, count, cursor = progress
            if cursor is not None and (not cls._object_identity(cursor) or cursor not in positions):
                raise ValueError('stale operation 5 cursor')
            start = len(nodes) if cursor is None else positions[cursor]
            if not start or not nodes[start - 1][1] or count != sum(gate for _, gate in nodes[:start]):
                raise ValueError('inconsistent operation 5 count')
        elif progress is not None:
            raise ValueError('unexpected operation 5 checkpoint')
        calls = []
        for i in range(start, len(nodes)):
            node, gate = nodes[i]
            if gate:
                calls.append(node)
                count += 1
                if count % 8 == 0:
                    cursor = nodes[i+1][0] if i+1 < len(nodes) else None
                    return dict(calls=tuple(calls), progress=(owner, count, cursor),
                                helper_status=49, resumed_verified=False)
        return dict(calls=tuple(calls), progress=None, helper_status=None, resumed_verified=False)

    @staticmethod
    def replay_thread_handle(handle, releases):
        """b3+999c updates bits 10..26. Return active and free forms of the
        same slot. Never treat numeric equality as proof of object identity.
        """
        if (type(handle) is not int or not 0 <= handle < 2**32 or handle & (1 << 27)
                or (handle & 1023) < 5 or type(releases) is not int or releases <= 0):
            raise ValueError('invalid active thread handle')
        low = (handle + (releases << 10)) & ((1 << 27) - 1)
        active = (handle & 0xf0000000) | low
        return dict(slot=low & 1023, free=active | (1 << 27), active=active,
                    same_number=active == handle, same_object_verified=False)

    @classmethod
    def replay_common_id(cls, *, entries, current):
        """197bdc compares addresses only. Keep trace generations outside the ID list."""
        if (not cls._object_identity(current) or type(entries) is not tuple
                or any(not cls._object_identity(key) for key in entries)
                or len({key[0] for key in entries}) != len(entries)):
            raise ValueError('ambiguous common object directory')
        for number, key in enumerate(entries, 1):
            if key[0] == current[0]:
                return dict(number=number, stale=key != current, removal_verified=False)
        return dict(number=None, stale=False, removal_verified=False)

    @classmethod
    def replay_waiter_exit(cls, *, registered, exiting, waiter, selected, priority, result):
        """b3+3100 records a result before b4+26f8 can skip enqueue.
        Require an independently observed scheduler selection for the same waiter.
        """
        if (any(not cls._object_identity(key) for key in (registered, exiting, waiter))
                or (selected is not None and not cls._object_identity(selected))
                or type(priority) is not int or not 0 <= priority <= 255
                or type(result) is not int or not 0 <= result < 2**32):
            raise ValueError('invalid waiter exit')
        same = registered == exiting
        enqueued = priority != 255
        return dict(same_target=same, queue_eligible=enqueued,
                    observed_result=result if same and enqueued and selected == waiter else None,
                    callback_drain_verified=False)

    @classmethod
    def replay_smem_lookup(cls, regions, host, low, high, reverse):
        """Use the current partition header after selecting the v1 descriptor.
        A missing size takes the -4 path without looking at the previous base.
        """
        if (type(host) is not int or not (0 <= host <= 22 or host == 65535)
                or type(reverse) is not bool):
            raise ValueError('invalid SMEM host')
        descriptors = cls.replay_smem_regions(**regions)
        slot = 0 if host == 65535 else host
        if slot not in descriptors:
            return dict(status=-4, candidate=False, contents_verified=False)
        current = dict(descriptors[slot], low=low, high=high)
        if type(low) is not int or type(high) is not int or not 32 <= low <= high <= current['size']:
            raise ValueError('invalid live SMEM header')
        # 34e690 and 34e654 expand committed pages before the next allocation.
        skew = current['skew']
        left, right = current['low_limit'], current['high_limit']
        if low > left:
            gap = low - left + ((skew + left) & 4095)
            current['low_limit'] += (gap + 4095) & ~4095
        if high < right:
            gap = right - high + ((skew + high) & 4095)
            current['high_limit'] -= (gap + 4095) & ~4095
        return cls.replay_smem_frontiers(**current, reverse=reverse)

    @classmethod
    def replay_p9415_timer(cls, *, linked, linked_under_lock, fallback, running, flushed,
                            late_queue):
        """del_timer rechecks the link under the base lock. A lost race
        falls through to the work queue acquisition path at ce188.
        """
        if (type(linked) is not bool or type(linked_under_lock) is not bool
                or (linked_under_lock and not linked)):
            raise ValueError('invalid timer observation')
        if linked_under_lock:
            if fallback is not None:
                raise ValueError('unexpected queue fallback')
            attempts = ('timer',)
        else:
            if type(fallback) is not tuple or 'timer' in fallback:
                raise ValueError('missing work queue outcome')
            attempts = fallback
        row = cls.replay_cep_cancel(attempts, running=running, flushed=flushed,
                                    late_queue=late_queue)
        return dict(row, timer_removed=linked_under_lock, raced=linked and not linked_under_lock)

    @classmethod
    def replay_debug_retry(cls, *, expired, request, callbacks, previous=None, **route):
        """A timed-out reader leaves a shared completion and cache behind.
        Callback tuples carry (after_reset, observed_origin, frame). Origins
        are supplied by the test harness. The wire has no generation field.
        """
        if (not cls._object_identity(expired) or not cls._object_identity(request)
                or expired[0] != request[0] or expired[1] >= request[1]
                or type(callbacks) is not tuple):
            raise ValueError('invalid debug retry')
        pending = []
        for event in callbacks:
            if (type(event) is not tuple or len(event) != 3 or type(event[0]) is not bool
                    or not cls._object_identity(event[1]) or event[1] not in (expired, request)
                    or type(event[2]) is not bytes or len(event[2]) < 12):
                raise ValueError('invalid debug retry event')
            after, origin, frame = event
            if after:
                pending.append((origin, frame))
            elif pending or origin != expired:
                raise ValueError('out-of-order debug reset')
            elif (len(frame) == 284 and struct.unpack_from('<I', frame, 8)[0] == 55
                  and struct.unpack_from('<i', frame, 24)[0] >= 0):
                previous = (origin, frame)
        row = cls.replay_debug_wait(request=request, opcode=55, previous=previous,
                                    notifications=tuple(pending), **route)
        return dict(row, timeout_isolation_verified=False)

    @classmethod
    def replay_debug_dispatch(cls, *, registration, current, queued, **wait):
        """Replay owner lookup separately from request matching.

        Each queued frame has (after_reset, origin, captured_registration, frame).
        Generation labels come from the host, never from the RPMsg owner word.
        A stale client capture makes the entire observed wait ambiguous.
        """
        if (not cls._object_identity(registration) or not cls._object_identity(current)
                or type(queued) is not tuple):
            raise ValueError('invalid debug client trace')
        callbacks = []
        stable = registration == current
        for entry in queued:
            if (type(entry) is not tuple or len(entry) != 4 or type(entry[0]) is not bool
                    or not cls._object_identity(entry[1]) or not cls._object_identity(entry[2])
                    or type(entry[3]) is not bytes or len(entry[3]) < 12):
                raise ValueError('invalid queued frame')
            after, origin, captured, frame = entry
            if struct.unpack_from('<I', frame)[0] != 32783:
                continue
            stable &= captured == registration
            callbacks.append((after, origin, frame))
        row = cls.replay_debug_retry(callbacks=tuple(callbacks), **wait)
        if not stable:
            row.update(unique_match=False, payload=None)
        return dict(row, stable_registration=stable, routed=len(callbacks))

    @classmethod
    def replay_operation5_entries(cls, entries, *, operation4, operation5):
        """Consume only explicitly observed entries. A helper return of 49
        leaves a checkpoint but does not generate another invocation.
        """
        # b9+2acf0 and 2ad2c test the outer returns, not helper status.
        if (type(entries) is not tuple or type(operation4) is not int
                or not -(2**31) <= operation4 < 2**32
                or (operation4 != 0 and (entries or operation5 is not None))):
            raise ValueError('invalid operation 4 handoff')
        if operation4:
            return dict(calls=(), progress=None, resumed_verified=False, next_pc=0x2acf4)
        if not entries or type(operation5) is not int or not -(2**31) <= operation5 < 2**32:
            raise ValueError('missing operation 5 trace')
        calls = []
        progress = None
        for index, entry in enumerate(entries):
            if type(entry) is not tuple or len(entry) != 2:
                raise ValueError('invalid operation 5 entry')
            owner, nodes = entry
            if index and (progress is None or nodes != entries[0][1]):
                raise ValueError('operation 5 traversal replaced or finished')
            row = cls.replay_operation5(owner=owner, nodes=nodes, state=5 if index else 4,
                                        progress=progress)
            calls.extend(row['calls'])
            progress = row['progress']
        return dict(calls=tuple(calls), progress=progress, resumed_verified=False,
                    next_pc=0x2ad30 if operation5 else 0x2ad40)

    @classmethod
    def replay_tlb_lookup(cls, *, address, context, index, probed, sampled, value):
        """b1+2eec probes under the TLB lock. b3+9cfc reads later.
        The host annotates slot generations on each side of the unlock.
        """
        if (any(type(x) is not int or not 0 <= x < 2**32
                for x in (address, context, index))
                or not cls._object_identity(probed) or not cls._object_identity(sampled)
                or type(value) is not int or not 0 <= value < 2**64):
            raise ValueError('invalid TLB observation')
        key = ((context & 0xfff) << 20) | (address >> 12)
        slot = -1 if index & 0x80000000 else index
        read = 0 <= slot <= 255
        return dict(key=key, slot=slot, read=read,
                    candidate=value if read and probed == sampled else None,
                    submission_verified=False)

    @classmethod
    def replay_smem_guard(cls, *, before, after, depth, acquired, released, writers):
        """Host observations around one slot-3 lookup. An unchanged image or
        a register already reading 1 cannot identify the current lock owner.
        Writers counts observed updates, including replacement and restoration.
        """
        if (type(depth) is not int or not 0 <= depth < 0xffffffff
                or type(writers) is not int or writers < 0
                or not cls._object_identity(acquired) or not cls._object_identity(released)):
            raise ValueError('invalid SMEM guard trace')
        row = cls.replay_smem_snapshots(before=before, after=after)
        consistent = row['stable'] and acquired == released and writers == 0
        return dict(row, offset=row['offset'] if consistent else None, consistent=consistent,
                    clear_on_exit=depth == 0, exclusion_verified=False)

    @classmethod
    def replay_smem_snapshots(cls, *, before, after):
        """Require a stable, complete region across the two observations.
        Identity includes the host generation, even for byte-identical reuse.
        """
        def inspect(snapshot):
            if type(snapshot) is not tuple or len(snapshot) != 3:
                raise ValueError('invalid SMEM observation')
            identity, alignment, region = snapshot
            return cls.replay_smem_rescan(region=region, alignment=alignment,
                                          owner=identity, current=identity)['offset']

        first, last = inspect(before), inspect(after)
        stable = first is not None and first == last and before == after
        return dict(offset=first if stable else None, stable=stable, contents_verified=False)

    @classmethod
    def replay_rx_lifetime(cls, *, registration, events, probe_failure=None):
        """Interleave one RX lookup and unregister on the shared client mutex.
        The event stream labels accesses after unlock. It cannot establish an
        external reference or prove that vendor callbacks are safe to invoke.
        """
        if not cls._object_identity(registration) or type(events) is not tuple:
            raise ValueError('invalid RX trace')
        paths = {'rx': ('find', 'unlock_rx', 'load', 'invoke', 'return'),
                 'remove': ('unlink', 'unlock_remove', 'free', 'remove_return', 'release_private')}
        # The two managed-array failures occur after successful registration.
        # No driver remove is seen on those direct exits. An independent
        # provider teardown would require a different trace.
        if probe_failure is not None:
            if type(probe_failure) is not int or probe_failure not in (0x1a8, 0x1c4):
                raise ValueError('unknown RX allocation failure')
            paths['remove'] = ('probe_error', 'release_private')
        steps = dict(rx=0, remove=0)
        # release_private is a separate host observation of device cleanup.
        risk = private_risk = False
        for event in events:
            if (type(event) is not tuple or len(event) != 2 or type(event[0]) is not str
                    or not cls._object_identity(event[1]) or event[1] != registration):
                raise ValueError('mismatched RX client')
            action = event[0]
            actor = 'rx' if action in paths['rx'] else 'remove'
            step = steps[actor]
            if (step == len(paths[actor]) or paths[actor][step] != action
                    or (action == 'find' and probe_failure is None and steps['remove'])
                    or (action == 'unlink' and steps['rx'] == 1)):
                raise ValueError('invalid RX ordering')
            if action == 'invoke' and steps['remove'] == len(paths['remove']):
                private_risk = True
            if 0 < steps['rx'] < len(paths['rx']):
                risk |= action == 'free'
                private_risk |= action == 'release_private'
            steps[actor] += 1
        return dict(release_overlap=risk, private_overlap=private_risk,
                    unlink_observed=probe_failure is None and steps['remove'] > 0,
                    private_released=steps['remove'] == len(paths['remove']),
                    callback_finished=steps['rx'] == len(paths['rx']),
                    external_hold_verified=False)

    @classmethod
    def replay_ready_pick(cls, *, ready, waiter, registered, exiting, result):
        """b4+28c0 removes the first node at the lowest set priority.
        Input order is insertion order. Priority 255 never enters the queue.
        """
        if (type(ready) is not tuple or any(type(entry) is not tuple or len(entry) != 2
                or not cls._object_identity(entry[0]) or type(entry[1]) is not int
                or not 0 <= entry[1] <= 255 for entry in ready)):
            raise ValueError('invalid ready list')
        priorities = dict(ready)
        if (len(priorities) != len(ready) or not cls._object_identity(waiter)
                or waiter not in priorities):
            raise ValueError('missing or duplicated thread')
        eligible = [key for key, priority in ready if priority < 255]
        selected = min(eligible, key=priorities.get, default=None)
        row = cls.replay_waiter_exit(registered=registered, exiting=exiting, waiter=waiter,
                                    selected=selected, priority=priorities[waiter], result=result)
        return dict(row, selected=selected, resumed_verified=False)

    @staticmethod
    def replay_mapping_result(*, saved_index, tlb_status, original_page):
        """b3+a518 saves r21 before the optional 9bc4 call. Follow the
        subsequent a590 and 14894 returns for the selector-zero path only.
        """
        if (type(original_page) is not int or not 0 <= original_page < 2**20
                or type(saved_index) is not int or not -(2**31) <= saved_index < 2**31
                or (tlb_status is not None and
                    (type(tlb_status) is not int or not -(2**31) <= tlb_status < 2**31))):
            raise ValueError('invalid mapping return')
        status = original_page if saved_index == -66 else min(saved_index, 0)
        return dict(inner=saved_index, outer=status, continued=status >= 0,
                    lost_error=tlb_status is not None and tlb_status < 0 and status >= 0,
                    readback_verified=False)

    @classmethod
    def replay_smem_rescan(cls, *, region, alignment, owner, current):
        """Conservative host scan of both committed spans for item 135.
        Require one complete candidate even if firmware would stop at the first.
        """
        if (not cls._object_identity(owner) or not cls._object_identity(current)
                or type(region) is not bytes or not 32 <= len(region) <= 1 << 20
                or type(alignment) is not int or not 8 <= alignment <= 4096
                or alignment & (alignment - 1)):
            raise ValueError('invalid SMEM snapshot')
        reject = dict(offset=None, contents_verified=False)
        magic, _, size, low, high = struct.unpack_from('<5I', region)
        if (owner != current or magic != 0x54525024 or size != len(region)
                or not 32 <= low <= high <= size):
            return reject
        match = None
        seen = set()
        for reverse in (False, True):
            header = max(16, alignment) if reverse else 16
            edge = size if reverse else 32
            remaining = size - high if reverse else low - 32
            while remaining:
                if remaining < header:
                    return reject
                cursor = edge - header if reverse else edge
                marker, item, length, pad = struct.unpack_from('<HHIH', region, cursor)
                extent = length + header
                if marker != 0xa5a5 or extent > remaining or pad > length or not length:
                    return reject
                # A conflict anywhere invalidates this host snapshot.
                if item in seen:
                    return reject
                seen.add(item)
                if item == 135:
                    if not 100 <= length - pad <= 104 or length < 104:
                        return reject
                    match = cursor - length if reverse else cursor + 16
                remaining -= extent
                edge += -extent if reverse else extent
        return dict(offset=match, contents_verified=False)

    @classmethod
    def replay_array_teardown(cls, *, sample, cleared, released, live_readers, platform,
                              sample_guard, release_guard, trap_hit):
        """Track the separate array loads around the b17 teardown calls."""
        if (any(not cls._object_identity(v) for v in (sample, cleared, released))
                or type(live_readers) is not int or live_readers < 0
                or type(platform) is not int or not 0 <= platform < 2**32
                or type(sample_guard) is not bool or type(release_guard) is not bool
                or (type(trap_hit) is not bool if release_guard else trap_hit is not None)):
            raise ValueError('invalid array teardown')
        target = 0x85130 if platform in (8, 34, 1, 21) else 0x851e0 if platform in (11, 31) else None
        if target is None:
            raise ValueError('no array release on this platform')
        return dict(target=target, signal_reset=release_guard, same_object=sample == cleared == released,
                    guard_changed=sample_guard != release_guard, readers_present=live_readers > 0,
                    wait_queue_hit=trap_hit, exclusion_verified=False, release_allowed=False)

    @classmethod
    def replay_project_getters(cls, *, second_status, loads, **lookup):
        """Distinguish a continuing UEFI branch from a current protocol."""
        row = cls.replay_project_lookup(**lookup)
        if (type(loads) is not tuple or
                (type(second_status) is not int or not 0 <= second_status < 2**64
                 if row['continues'] else second_status is not None)):
            raise ValueError('invalid second lookup')
        reached = row['continues'] and second_status == 0
        if (len(loads) != (3 if reached else 0)
                or any(not cls._object_identity(key) for key in loads)):
            raise ValueError('invalid protocol reloads')
        stable = reached and all(key == lookup['observed'] for key in loads)
        return dict(row, getters_reached=reached, stable_protocol=stable,
                    current_candidate=stable and row['current_candidate'])

    @classmethod
    def replay_cursor_publication(cls, attempts, *, capacity, start, observations):
        """Model only the contiguous b9+1efb8 sender, once actually reached.

        One (cursor readback, notification status) pair per successful
        payload. None denotes no notification provider. The local read
        and the peer's consumption are separate observations.
        """
        row = cls.replay_debug_sender(attempts)
        if (type(capacity) is not int or not 32 < capacity < 2**32 or capacity % 8
                or type(start) is not int or not 0 <= start < capacity or start % 8
                or any(attempt[2] > capacity or attempt[2] % 8 for attempt in attempts)
                or type(observations) is not tuple or len(observations) != len(row['fragments'])):
            raise ValueError('invalid cursor trace')
        cursor = start
        writes = []
        consistent = True
        for (length, _), event in zip(row['fragments'], observations):
            if (type(event) is not tuple or len(event) != 2
                    or type(event[0]) is not int or not 0 <= event[0] < 2**32
                    or event[1] is not None and (type(event[1]) is not int
                                                 or not -2**31 <= event[1] < 2**31)):
                raise ValueError('invalid publication observation')
            # 1b064 aligns the header and payload separately. 2f988
            # publishes once, even when the later notification fails.
            cursor = (cursor + 16 + ((length + 7) & ~7)) % capacity
            writes.append(cursor)
            consistent &= event == (cursor, 0)
        return dict(row, writes=tuple(writes), cursor=cursor,
                    local_sequence_ok=consistent and row['remaining'] == 0,
                    peer_consumption_verified=False)

    @classmethod
    def replay_project_lookup(cls, *, status, cached, observed, published):
        """QcomChargerDxeLA 688c can proceed after a failed lookup."""
        if (type(status) is not int or not 0 <= status < 2**64
                or any(key is not None and not cls._object_identity(key)
                       for key in (cached, observed, published))):
            raise ValueError('invalid project lookup')
        return dict(continues=status == 0 or observed is not None,
                    retained=observed is not None and observed == cached,
                    current_candidate=status == 0 and observed is not None and observed == published,
                    boot_arguments_verified=False)

    @staticmethod
    def replay_debug_sender(attempts):
        """Replay b9+1efb8 for the contiguous 528-byte reply.

        Each observation contains provider span, transport cap, free ring
        bytes, header success and payload success. None means no attempt.
        No live cursor, platform selection or peer acceptance is inferred.
        """
        if type(attempts) is not tuple:
            raise ValueError('invalid fragment attempts')
        remaining = 528
        submitted = []
        rollbacks = 0
        for attempt in attempts:
            if type(attempt) is not tuple or len(attempt) != 5 or not remaining:
                raise ValueError('invalid fragment attempt')
            span, cap, free, header, payload = attempt
            if any(type(n) is not int or not 0 <= n < 2**32 for n in (span, cap, free)):
                raise ValueError('invalid fragment bound')
            # Host replay rejects zero progress. Only free > 32 enters
            # the data path. The separate control command is not data.
            chunk = min(remaining, span, cap, max(0, free-32))
            if not chunk:
                if header is not None or payload is not None:
                    raise ValueError('unexpected send without capacity')
                continue
            if (type(header) is not bool or header and type(payload) is not bool
                    or not header and payload is not None):
                raise ValueError('inconsistent fragment results')
            if not header:
                continue
            if not payload:
                rollbacks += 1
                continue
            remaining -= chunk
            submitted.append((chunk, remaining))
        return dict(fragments=tuple(submitted), remaining=remaining, cursor_restores=rollbacks,
                    delivery_verified=False)

    @classmethod
    def replay_limit_binding(cls, *, observations, writer, requested_code, status, byte):
        """Three table loads and the later bus fetch for device index 7.

        Model, bus and epoch are independent host observations. Even a
        stable table does not authenticate the physical device or sample.
        """
        if type(observations) is not tuple or len(observations) != 4:
            raise ValueError('missing binding observations')
        for record in observations:
            if (type(record) is not tuple or len(record) != 3
                    or any(type(n) is not int or not 0 <= n <= 255 for n in record[:2])
                    or type(record[2]) is not int or record[2] <= 0):
                raise ValueError('invalid binding observation')
        model, bus, epoch = observations[-1]
        sample = cls.replay_limit_register(writer=writer, reader=(0, bus, epoch),
                                           requested_code=requested_code, status=status, byte=byte)
        bound = len(set(observations)) == 1 and cls._icl_address(model) == 0x2952
        if not bound:
            sample.update(scaled_output=None, setting_matches=False)
        return dict(sample, binding_consistent=bound, effective_limit_ma=None, release_allowed=False)

    @staticmethod
    def replay_cdt_request4(record):
        """Inspect the fixed XBL handoff copy. Do not accept partial records."""
        if type(record) is not bytes or len(record) != 0x188:
            raise ValueError('invalid XBL directory image')
        version, count = struct.unpack_from('<II', record)
        eligible = version >= 0x20000 and count > 4 and record[4*24+24] != 0
        value = struct.unpack_from('<Q', record, 4*24+16)[0] if eligible else None
        return dict(value=value, selector=None if value is None else value & 0xffffffff,
                    medium_verified=False)

    @staticmethod
    def select_debug_intent(capacities):
        """b9+2f7e0, conditional on the non-vector 1f1bc route."""
        if (type(capacities) is not tuple or
                any(type(n) is not int or not 0 <= n < 2**32 for n in capacities)):
            raise ValueError('invalid remote intent capacities')
        candidates = ((size, index) for index, size in enumerate(capacities) if size >= 528)
        return min(candidates, default=(None, None))[1]

    @classmethod
    def replay_debug_fragments(cls, *, fragments, packet, **exchange):
        """Check one observed intent before handing its payload to the parser.

        The host requires exact accounting, even where GlinkDxe only tests
        received >= total. No truncation or synthetic packet completion.
        """
        if type(fragments) is not tuple or not fragments or type(packet) is not bytes:
            raise ValueError('missing fragment trace')
        remaining = len(packet)
        for part in fragments:
            if (type(part) is not tuple or len(part) != 2
                    or any(type(n) is not int or not 0 <= n <= 4096 for n in part)
                    or not part[0] or sum(part) != remaining or remaining > 4096):
                raise ValueError('inconsistent receive lengths')
            remaining = part[1]
        if remaining:
            raise ValueError('incomplete receive')
        return dict(cls.replay_debug_exchange(packet=packet, **exchange),
                    callback_length=len(packet), fragment_count=len(fragments))

    @staticmethod
    def replay_limit_register(*, writer, reader, requested_code, status, byte):
        """Compare synthetic (controller, bus, epoch) observations of 0x2952."""
        def identity(key):
            return (type(key) is tuple and len(key) == 3
                    and all(type(n) is int and 0 <= n <= 255 for n in key[:2])
                    and type(key[2]) is int and key[2] > 0)

        if (not identity(writer) or not identity(reader)
                or type(requested_code) is not int or not 0 <= requested_code <= 100
                or type(status) is not int or not 0 <= status <= 0xffff
                or type(byte) is not int or not 0 <= byte <= 255):
            raise ValueError('invalid register observation')
        # e8784 leaves the output untouched on failure. A matching setting
        # cannot establish actual current, protection or measurement units.
        return dict(scaled_output=None if status else byte * 50,
                    setting_matches=status == 0 and writer == reader and byte == requested_code,
                    measured_current=None, overcurrent_verified=False)

    @classmethod
    def replay_project_record(cls, *, previous, current, publication_status, install_status):
        """OplusProject after initial setup. The protocol install result
        replaces record 135's return status. Identities include host epochs.
        """
        if (any(type(s) is not int or not 0 <= s < 2**64 for s in (publication_status, install_status))
                or any(key is not None and not cls._object_identity(key) for key in (previous, current))
                or publication_status and current is not None):
            raise ValueError('invalid project publication')
        retained = previous if publication_status else current
        return dict(entry_status=install_status, pointer=retained,
                    stale=bool(publication_status and previous is not None),
                    query_candidate=not publication_status and not install_status and current is not None,
                    boot_arguments_verified=False)

    @staticmethod
    def replay_input_limit_ack(*, packet, transport_status):
        """Observe a synthetic opcode 49 reply only. The UEFI success
        print uses the original request, with no current measurement.
        """
        if (type(packet) is not bytes or len(packet) != 24
                or type(transport_status) is not int or not 0 <= transport_status < 2**64):
            raise ValueError('invalid input limit acknowledgment')
        owner, kind, opcode, prop, status = struct.unpack('<4I4xi', packet)
        if (owner, kind, opcode, prop) != (0x800a, 1, 49, 32):
            raise ValueError('unrelated input limit acknowledgment')
        return dict(success_log=transport_status == 0, remote_status=status,
                    measured_current=None, independent_ocp_verified=False)

    @classmethod
    def replay_debug_transport(cls, *, intents, copy_status, submit_status, **exchange):
        """Method 260 for the 528-byte producer on a connected link.
        Each result is a GlinkDxe post status. No transport conversion
        or delivery is assumed. The packet is an independent observation.
        """
        if (type(intents) is not tuple or len(intents) != 6
                or any(type(v) is not int or not -(1 << 31) <= v < 1 << 31
                       for v in (*intents, copy_status))
                or (submit_status is not None) != (copy_status >= 0)
                or submit_status is not None and (type(submit_status) is not int
                                                   or not -(1 << 31) <= submit_status < 1 << 31)):
            raise ValueError('invalid debug transport trace')
        row = cls.replay_debug_exchange(**exchange)
        # b9 935c0 requests 16 bytes of metadata in addition to the
        # payload. Only the signed low byte survives 20af4.
        submitted = copy_status >= 0
        returned = None if not submitted else ((submit_status + 128) & 255) - 128
        posts = intents.count(0)
        return dict(row, allocation=544, submitted_length=528 if submitted else None,
                    submit_return=returned, successful_posts=posts, requested_capacity=4096,
                    raw=None, conversion_verified=False, delivery_verified=False)

    @classmethod
    def replay_converted_current(cls, *, base, available, result, base_status, branches):
        """Context +24 == 1, operation 1. Each participating branch is
        (status, new raw word or None, reached the x1000 block). Model
        the signed high product, shift and sign correction without
        assigning a physical unit to the resulting diagnostic word.
        """
        adc = cls.replay_pm07_adc(46, available=available, result=result, transport_status=base_status)
        if (type(base) is not int or not -(1 << 31) <= base < 1 << 31
                or type(branches) is not tuple or len(branches) > 2):
            raise ValueError('invalid converted current input')

        def signed(word):
            return ((word + (1 << 31)) & 0xffffffff) - (1 << 31)

        total = base if adc['output_copied'] else None
        scratch = 0
        status = base_status
        unreliable = not adc['candidate_sample']
        overflow = False
        for entry in branches:
            if type(entry) is not tuple or len(entry) != 3:
                raise ValueError('invalid converted current branch')
            error, value, scale = entry
            if (type(error) is not int or not 0 <= error <= 65535 or type(scale) is not bool
                    or value is not None and (not scale or type(value) is not int
                                               or not -(1 << 31) <= value < 1 << 31)):
                raise ValueError('invalid conversion output')
            status |= error
            unreliable |= value is None or not scale
            if value is not None:
                scratch = value
            if scale:
                product = scratch * 1000
                scratch = signed(product)
                overflow |= scratch != product
            high = (scratch * 274877907) >> 32
            contribution = (high >> 6) + int(high < 0)
            if total is not None:
                addition = total + contribution
                total = signed(addition)
                overflow |= total != addition
        return dict(log_word=total, aggregate_status=status, overflow=overflow,
                    branch_unreliable=unreliable or overflow or status != 0,
                    independent_ocp_verified=False)

    @classmethod
    def replay_cdt_route(cls, *, installed, enumerated, opened):
        """Require one stable selector and instance across all three lookups."""
        rows = [cls.replay_cdt_media(key) for key in (installed, enumerated, opened)]
        stable = installed == enumerated == opened and rows[0]['installs_table']
        args = rows[2]['open_args']
        provider = cls.replay_cdt_provider(args[0]) if stable else None
        return dict(open_args=args, read=provider['read'] if provider else None,
                    stable=stable, medium_verified=False)

    @staticmethod
    def replay_spmi_commit(*, enabled, reached_end, before, observed):
        """81c84 handles descriptors still disabled after the mapping loop.
        Compare a separate host observation. No post-store load is assumed.
        """
        def pair(words):
            return (type(words) is tuple and len(words) == 2
                    and all(type(w) is int and 0 <= w < 2**32 for w in words))

        if (type(enabled) is not bool or type(reached_end) is not bool
                or not pair(before) or observed is not None and not pair(observed)):
            raise ValueError('invalid SPMI commit')
        expected = (before[0] & ~1, before[1] | 1) if reached_end and not enabled else None
        return dict(expected=expected, matches=expected is not None and expected == observed,
                    firmware_readback_verified=False)

    @classmethod
    def replay_debug_exchange(cls, *, request, reply, packet, previous, poll_status,
                              aggregate_status, branch_unreliable):
        """One 0x10002 receive callback and poll, with the link up.
        Model the firmware cache separately from the HAL's accepted sample.
        The request identity and producer diagnostics are host observations.
        """
        def matches(frame):
            return (type(frame) is bytes and len(frame) in (80, 528)
                    and struct.unpack_from('<3I', frame) == (0x800a, 1, 0x10002))

        if (not matches(packet) or previous is not None and (not matches(previous) or len(previous) != 80)
                or type(aggregate_status) is not int or not 0 <= aggregate_status <= 0xffff
                or type(branch_unreliable) is not bool):
            raise ValueError('invalid debug exchange')
        # 2fe8 skips the copy on the long form. 26f8 still sees zero.
        updated = len(packet) == 80
        cache = packet if updated else previous
        observed = cls.replay_charger_debug(request=request, reply=reply, status=poll_status,
                                            packet=packet)
        if aggregate_status or branch_unreliable:
            observed['raw'] = None
        return dict(observed, completion_flag=True, cache_updated=updated,
                    cached_length=None if cache is None else struct.unpack_from('<I', cache, 76)[0])

    @classmethod
    def replay_debug_producer(cls, *, base, branches, available, result, base_status, outer_status):
        """b17 19dce4, direct-add path. Keep the diagnostic value separate
        from both the local error accumulator and the outgoing length.
        """
        if type(outer_status) is not int or not 0 <= outer_status <= 0xffff:
            raise ValueError('invalid outer debug status')
        total = cls.replay_pm07_total(base, branches, available=available,
                                     result=result, base_status=base_status)
        aggregate = base_status
        for status, _ in branches:
            aggregate |= status
        return dict(log_word=total['log_word'], aggregate_status=aggregate,
                    branch_unreliable=total['branch_unreliable'] or total['log_word'] is None,
                    reported_length=0 if outer_status else 64, send_size=528,
                    independent_ocp_verified=False)

    @staticmethod
    def replay_cdt_provider(device_type):
        """8e7ac dispatch, including fallback. All four close slots return zero."""
        if type(device_type) is not int or not 0 <= device_type < 2**32:
            raise ValueError('invalid CDT device type')
        read, close = {1: (0x8e960, 0x8e9d8), 2: (0x8f3c0, 0x8f428),
                       4: (0x8ef90, 0x8f04c)}.get(device_type, (0x8f96c, 0x8f974))
        return dict(read=read, close=close, fallback=read == 0x8f96c,
                    close_status=0, release_verified=False)

    @staticmethod
    def replay_spmi_mode(*, previous, enable, init_status):
        """3ffb4 enables, 40168 forwards successful init's zero.
        Disabling updates the descriptor without undoing either MMIO change.
        """
        if (type(previous) is not bool or type(enable) is not bool or type(init_status) is not int
                or not 0 <= init_status < 2**32):
            raise ValueError('invalid SPMI mode transition')
        return dict(enabled=previous if init_status else enable,
                    mmio_updates=2 if enable and not init_status else 0,
                    hardware_restored_verified=False)

    @classmethod
    def replay_charger_debug(cls, *, request, reply, status, packet):
        """PmicGlinkDxe 35a0 requests 64 bytes. The packet has no host
        epoch. Require independent correlation before exposing raw fields.
        """
        if (not cls._object_identity(request) or not cls._object_identity(reply)
                or type(status) is not int or not 0 <= status < 2**64
                or type(packet) is not bytes):
            raise ValueError('invalid charger debug observation')
        raw = None
        if len(packet) == 80 and request == reply and status == 0:
            owner, kind, opcode = struct.unpack_from('<3I', packet)
            size, = struct.unpack_from('<I', packet, 76)
            if (owner, kind, opcode, size) == (0x800a, 1, 0x10002, 64):
                usb, wireless, ibus = struct.unpack_from('<I4xIi', packet, 12+28)
                raw = dict(usb_icl=usb, wireless_icl=wireless, ibus=ibus)
        return dict(raw=raw, independent_ocp_verified=False, shunt_verified=False)

    @staticmethod
    def replay_spmi_refill(*, enabled, status, mapping_written, remove_ok, install_ok):
        """One XBL 82938 recovery attempt. A failed software update
        cannot establish that an earlier hardware write was undone.
        """
        if (type(enabled) is not bool or type(status) is not int or not 0 <= status < 2**32
                or type(mapping_written) is not bool):
            raise ValueError('invalid SPMI recovery')
        attempted = enabled and status == 28
        if (mapping_written and not attempted
                or remove_ok is not None and type(remove_ok) is not bool
                or install_ok is not None and type(install_ok) is not bool
                or (remove_ok is not None) != mapping_written
                or (install_ok is not None) != (remove_ok is True)):
            raise ValueError('inconsistent SPMI recovery steps')
        return dict(attempted=attempted, retry=install_ok is True,
                    partial_update=mapping_written and install_ok is not True,
                    feedback_verified=False)

    @classmethod
    def replay_timer_dispatch(cls, *, at_return, **event):
        """A pointer can be valid at dispatch yet retired before return."""
        if at_return is not None and not cls._object_identity(at_return):
            raise ValueError('invalid timer return identity')
        row = cls.replay_timer_pointer(**event)
        entered = row['callback'] is not None
        return dict(row, retired_in_flight=entered and event['captured'] != at_return,
                    drain_verified=False)

    @staticmethod
    def replay_cdt_close(*, occupied, index, service_status, release_status):
        """5ff68 invalidates a valid wrapper before calling service 23.
        Only a successful device close clears the pool slot at 8cc20.
        """
        if (type(occupied) is not tuple or len(occupied) != 5
                or any(type(v) is not bool for v in occupied)
                or type(index) is not int or not 0 <= index < 5 or not occupied[index]
                or type(service_status) is not int or not -2**31 <= service_status < 2**31
                or (service_status != 0 and release_status is not None)
                or (service_status == 0 and (type(release_status) is not int
                                            or not -2**31 <= release_status < 2**31))):
            raise ValueError('invalid CDT close')
        slots = list(occupied)
        slots[index] = service_status != 0
        return dict(occupied=tuple(slots), signature_valid=False, release_called=not service_status,
                    status=service_status or release_status, drained_verified=False)

    @classmethod
    def replay_locked_waiters(cls, *, owner, caller, waiters, **channel):
        """Under the shared lock hypothesis +20 and r17 stay fixed.
        Generations still need separate validation for each waiter.
        """
        if (any(type(v) is not int or not 0 <= v < 2**32 for v in (owner, caller))
                or type(waiters) is not tuple
                or any(type(w) is not tuple or len(w) != 2 for w in waiters)):
            raise ValueError('invalid locked waiter snapshot')
        return cls.replay_glink_waiters(
            check_owner=True, waiters=tuple((key, owner == caller, priority) for key, priority in waiters),
            **channel)

    @classmethod
    def replay_glink_waiters(cls, *, current_channel, flags_match, check_owner, mask_match, waiters):
        """One +32 list walk. da98 clears r24 before the loop. dac4
        reloads r25 each iteration but daf0 only conditionally writes r24.
        The per-iteration owner comparison is supplied by the host.
        """
        if type(waiters) is not tuple or not waiters:
            raise ValueError('missing waiter observations')
        status = 0
        results = []
        for entry in waiters:
            if type(entry) is not tuple or len(entry) != 3:
                raise ValueError('invalid waiter observation')
            waiter, owner_match, priority = entry
            row = cls.replay_glink_waiter(waiter_channel=waiter, current_channel=current_channel,
                                          flags_match=flags_match, check_owner=check_owner,
                                          owner_match=owner_match, mask_match=mask_match, priority=priority)
            status = row['status'] or status
            results.append(dict(row, status=status,
                                current_candidate=status == 0 and row['current_candidate']))
        return tuple(results)

    @staticmethod
    def replay_abl_arguments(*, length_query, append_query):
        """50c94 and 5155c query the platform separately. Neither check
        confirms that the final command line reached the kernel.
        """
        if any(type(v) is not int or not 0 <= v < 2**32 for v in (length_query, append_query)):
            raise ValueError('invalid ABL query')
        return dict(length_branch=length_query == 1, append_branch=append_query == 1,
                    consistent=(length_query == 1) == (append_query == 1), policy_verified=False)

    @classmethod
    def replay_unlinked_virq(cls, *, count, device, released):
        """Failed list validation followed by release on an empty list.
        devres lifetime is separate from the return at e14a0.
        """
        if not cls._object_identity(device) or (released is not None and not cls._object_identity(released)):
            raise ValueError('invalid RX device lifetime')
        record = cls.replay_virq_link(count=count, valid=False)
        return dict(record, explicit_free=False, release_return=0,
                    device_release_matches=released == device)

    @classmethod
    def replay_cdt_open(cls, *, selector, identifier, records, occupied):
        """XBL service 23 after installation. Records are (state, type,
        instance, 16-byte id). The first match shares a five-handle pool.
        """
        def valid_id(value):
            return type(value) is bytes and len(value) == 16

        media = cls.replay_cdt_media(selector)
        if (not media['installs_table'] or not valid_id(identifier) or type(records) is not tuple
                or type(occupied) is not tuple or len(occupied) != 5
                or any(type(x) is not bool for x in occupied)):
            raise ValueError('invalid CDT service arguments')
        match = None
        for i, record in enumerate(records):
            if (type(record) is not tuple or len(record) != 4 or not valid_id(record[3])
                    or any(type(x) is not int or not 0 <= x < 2**32 for x in record[:3])):
                raise ValueError('invalid CDT block record')
            if match is None and record == (2, *media['open_args'], identifier):
                match = i
        handle = occupied.index(False) if match is not None and False in occupied else None
        return dict(record_index=match, handle_index=handle, medium_verified=False)

    @staticmethod
    def replay_spmi_reset_offsets(*, bus, channel, override, mode, blocked):
        """Compare the enabled 825f8 reset loop with later channel reads.
        All offsets are relative to the selected base. 82724 can still
        fail after the loop has issued its stores.
        """
        if (type(bus) is not int or bus not in (0, 1)
                or type(channel) is not int or not 0 <= channel < (896, 128)[bus]
                or type(override) is not int or not 0 <= override < 2**64
                or type(mode) is not int or mode not in (0, 1)
                or type(blocked) is not bool or (not mode and blocked)):
            raise ValueError('invalid SPMI reset trace')
        base = override if bus == 0 and override else 0xc400000
        global_index = channel + 896*bus
        owner = 0x2d000 + bus*0x5000
        return dict(base=base, reset_owner=owner+4*global_index if mode else None,
                    read_owner=owner+4*channel, reset_map=0x2000+4*global_index if mode else None,
                    gate_map=0x2000+4*channel, failed_after_stores=blocked,
                    input_feedback_verified=False)

    @classmethod
    def replay_spmi_owner(cls, *, bus, channel, owner_word, prior, reset, discovery, owner_map,
                          gate_map, bitmap, source, destination, current_owner, entry):
        """80d88 resets bit 5. The 80f5c update alone only ORs it in.
        Model the accepted table entry, not hardware ownership.
        """
        if (type(reset) is not bool or type(prior) is not int or not 0 <= prior <= 255
                or type(owner_word) is not int or not 0 <= owner_word < 2**32
                or type(bus) is not int or bus not in (0, 1)
                or type(channel) is not int or not 0 <= channel < (896, 128)[bus]):
            raise ValueError('invalid SPMI owner record')
        # 80c98 and 80f90 sample the same address at different times.
        # 80a70 uses the local channel index even for controller one.
        if (any(type(x) is not int or not 0 <= x < 2**32 for x in (discovery, owner_map))
                or not discovery & 0xff00):
            raise ValueError('missing SPMI peripheral')
        owner = (prior & (0xc0 if reset else 0xe0)) | (owner_word & 15) | ((owner_map >> 19) & 32)
        row = cls.replay_spmi_channel(bus=bus, channel=channel, owner=owner, mapping=gate_map,
                                      bitmap=bitmap, source=source, destination=destination,
                                      current_owner=current_owner, entry=entry)
        return dict(row, owner=owner, owner_offset=0x2d000+bus*0x5000+4*channel,
                    mapping_offset=0x2000+4*(channel+896*bus), gate_offset=0x2000+4*channel,
                    map_changed=discovery != owner_map)

    @classmethod
    def replay_glink_named(cls, *, matches, current, owner_present, busy):
        """d9bc keeps scanning after equality. The return belongs to the
        opener. Waiters receive separate pairs at db0c.
        """
        if (not cls._object_identity(current) or type(matches) is not tuple or not matches
                or not all(cls._object_identity(key) and key[0] <= 65535 for key in matches)
                or any(a[0] >= b[0] for a, b in zip(matches, matches[1:]))
                or type(owner_present) is not bool or type(busy) is not bool):
            raise ValueError('invalid named channel scan')
        selected = matches[-1]
        rejected = owner_present and busy
        return dict(status=35 if rejected else 0, handle=-1 if rejected else selected[0],
                    current_candidate=not rejected and selected == current, generation_verified=False)

    @staticmethod
    def replay_virq_link(*, count, valid):
        """After successful allocation at e1280, both continuing paths
        reach the counter increment. A successful return cannot prove linkage.
        """
        if type(count) is not int or not 0 <= count < 2**32 or type(valid) is not bool:
            raise ValueError('invalid VIRQ link')
        return dict(count=(count+1) & 0xffffffff, linked=valid, returned=0, drained_verified=False)

    @classmethod
    def replay_timer_pointer(cls, *, captured, live, **event):
        """Only for callbacks whose data word is a pointer. Copying the
        word does not retain the allocation. Epochs are host observations.
        """
        if (not cls._object_identity(captured) or captured[0] != event.get('data')
                or (live is not None and not cls._object_identity(live))):
            raise ValueError('invalid timer payload identity')
        row = cls.replay_timer_callback(**event)
        if captured != live:
            row.update(callback=None, args=())
        return row

    @staticmethod
    def replay_cdt_publish(*, old, new, owned, state, release_status):
        """Key zero after validation, via 3824c. No callback is executed."""
        if (any(type(v) is not int or not 0 <= v < 2**64 for v in (old, new))
                or type(owned) is not bool or type(state) is not int or not 0 <= state < 2**32):
            raise ValueError('invalid task record')
        unchanged = old == new and owned
        release = not unchanged and state == 2 and owned
        if ((release and (type(release_status) is not int or not 0 <= release_status < 2**32))
                or (not release and release_status is not None)):
            raise ValueError('inconsistent task release')
        publish = not unchanged and not release_status
        return dict(pointer=new if publish else old, owned=False if publish else owned,
                    state=2 if publish else state, published=publish, executed_verified=False)

    @staticmethod
    def replay_spmi_channel(*, bus, channel, bitmap, source, destination, mapping, owner, current_owner, entry):
        """Synthetic 80aac and 80b40 word updates, after table selection.
        No hardware read, write, or current conversion is performed.
        """
        if (type(bus) is not int or bus not in (0, 1)
                or type(channel) is not int or not 0 <= channel < (896, 128)[bus]
                or any(type(v) is not int or not 0 <= v < 2**32
                       for v in (bitmap, source, destination, mapping, entry))
                or any(type(v) is not int or not 0 <= v < 256 for v in (owner, current_owner))):
            raise ValueError('invalid SPMI channel')
        copy = bool(bitmap & (1 << (channel % 32)))
        # The conditional compare falls through to error 4 on owner mismatch.
        clear = bool(mapping & 0xfff00 and (owner & 31) == current_owner and owner & 32)
        return dict(copy_low_byte=copy, destination=(destination & ~255 | source & 255) if copy else destination,
                    clear_bit=clear, entry=entry & ~1 if clear else entry, input_feedback_verified=False)

    @classmethod
    def replay_timer_callback(cls, *, owner, queued, registered, kind, callback, data, elapsed):
        """Follow the b9+1923c producer through method 295. Host epochs
        are independent of the six copied words. Never invoke a pointer.
        """
        if (type(kind) is not int or kind not in (4, 5) or not cls._object_identity(registered)
                or any(type(v) is not int or not 0 <= v < 2**32 for v in (callback, data, elapsed))):
            raise ValueError('invalid timer callback')
        row = cls.replay_timer_client(owner=owner, queue=(queued,), copy_status=0, kind=kind)
        candidate = row['dispatch_candidate'] and registered == owner and callback != 0
        return dict(callback=callback if candidate else None,
                    args=((data,) if kind == 4 else (elapsed, data)) if candidate else (),
                    delivered_verified=False)

    @classmethod
    def replay_glink_reopen(cls, *, slot, head, count, retained_link):
        """Close both owners, then take the da30 automatic allocation path.
        A special close leaves +48 untouched. Only its low half is read.
        """
        if type(retained_link) is not int or not 0 <= retained_link < 2**16:
            raise ValueError('invalid saved link')
        recycled = cls.replay_glink_recycle(slot=slot, head=head, count=count, first_owner_cleared=True)
        link = recycled['next_slot']
        successor = retained_link if link is None else link
        return dict(handle=slot+1, successor=successor, retained=link is None,
                    count=61441 + int(successor != 65535), generation_verified=False)

    @staticmethod
    def replay_spmi_flags(writes):
        """Overlay synthetic byte ranges on the two pinned initial bytes.
        Virtual addresses are only compared, never dereferenced.
        """
        base = 0x148f8134
        flags = bytearray(2)
        if type(writes) is not tuple:
            raise ValueError('invalid SPMI trace')
        for item in writes:
            if type(item) is not tuple or len(item) != 2:
                raise ValueError('invalid SPMI write')
            address, data = item
            if (type(address) is not int or type(data) is not bytes or not data
                    or not 0 <= address <= 2**64-len(data)):
                raise ValueError('invalid SPMI range')
            start, end = max(base, address), min(base+2, address+len(data))
            if start < end:
                flags[start-base:end-base] = data[start-address:end-address]
        return dict(ready=flags[1] == 1, alternate=bool(flags[0]), input_feedback_verified=False)

    @staticmethod
    def replay_cdt_media(selector):
        """393dc chooses the interface. 60664 uses a second selector
        lookup at open. Model a stable value without assuming live media.
        """
        if type(selector) is not int or not 0 <= selector < 2**32:
            raise ValueError('invalid CDT media selector')
        args = {4: (1, 0), 5: (1, 1), 6: (4, 1), 8: (2, 1)}
        return dict(installs_table=selector in args, open_args=args.get(selector),
                    unchanged_success=selector in (11, 16), medium_verified=False)

    @classmethod
    def replay_timer_client(cls, *, owner, queue, copy_status, kind, wait_status=None):
        """b17+724c loops on returns 1 and 2. A failed copy has already
        consumed the node. Never dispatch a stale stack value on retry.
        """
        if wait_status is not None:
            if (type(wait_status) is not int or wait_status != 37 or not cls._object_identity(owner)
                    or type(queue) is not tuple or queue or copy_status is not None):
                raise ValueError('invalid empty timer wait')
            row = dict(return_status=2, freed=None, remaining=(), current_candidate=False,
                       delivered_verified=False)
        else:
            row = cls.replay_timer_dequeue(owner=owner, queue=queue, copy_status=copy_status)
        retry = row['return_status'] in (1, 2)
        if ((retry and kind is not None)
                or (not retry and (type(kind) is not int or not 0 <= kind < 2**32))):
            raise ValueError('invalid timer reply')
        targets = (0x1c8c, 0x726c, 0x1c9c, 0x7278, 0x1cc8, 0x1cac)
        target = targets[kind-1] if not retry and 1 <= kind <= 6 else None
        return dict(row, retry=retry, target=target,
                    dispatch_candidate=target is not None and row['current_candidate'])

    @staticmethod
    def replay_glink_recycle(*, slot, head, count, first_owner_cleared):
        """After a matching second owner closes, a live first owner
        prevents return to the free list. 61441 has a separate path.
        """
        if (type(slot) is not int or not 0 <= slot < 65535
                or type(head) is not int or not 0 <= head <= 65535
                or type(count) is not int or not 0 <= count < 2**32
                or type(first_owner_cleared) is not bool):
            raise ValueError('invalid GLINK recycle observation')
        special = first_owner_cleared and count == 61441
        linked = first_owner_cleared and not special
        return dict(head=slot if first_owner_cleared else head,
                    next_slot=head if linked else None, count=count+int(special),
                    generation_verified=False)

    @classmethod
    def replay_tracker_retry_store(cls, *, worker, active, loaded, reset):
        """199208–199210 can straddle the thread's reset to three.
        Epochs are supplied by the host. The work item stores no epoch.
        """
        if (not cls._object_identity(worker) or not cls._object_identity(active)
                or worker[0] != active[0] or type(loaded) is not int or not 0 <= loaded < 2**32
                or reset not in ('before_load', 'between', 'after_store')):
            raise ValueError('invalid tracker counter trace')
        value = 3 if reset == 'before_load' else loaded
        stored = (value-1) & 0xffffffff
        return dict(stored=stored, final=3 if reset == 'after_store' else stored,
                    old_store_after_reset=active != worker and reset != 'after_store',
                    worker_drained_verified=False)

    @classmethod
    def replay_platform_tasks(cls, calls):
        """Observed (method, CDT image or None, reached parse flag).
        The two task lists are independent. Never sort by file offset.
        """
        if type(calls) is not tuple:
            raise ValueError('invalid platform trace')
        source = None
        skipped = []
        for call in calls:
            if type(call) is not tuple or len(call) != 3:
                raise ValueError('invalid platform task')
            method, image, published = call
            if (type(method) is not int or method not in (96, 104)
                    or type(published) is not bool or (published and source is not None)):
                raise ValueError('invalid platform publication')
            row = cls.replay_platform_input(present=image is not None, cdt=image,
                                            parsed=source is not None)
            if row['parse_skipped']:
                skipped.append(method)
            elif published:
                source = (method, row['argument_offset'])
        return dict(first_parse=source, skipped=tuple(skipped), boot_order_verified=False)

    @classmethod
    def replay_timer_dequeue(cls, *, owner, queue, copy_status):
        """Timer method 295 after dequeue. A signed copy error consumes
        the record too. Host identities refer to the queue owner and epoch.
        """
        if (not cls._object_identity(owner) or type(queue) is not tuple
                or not 1 <= len(queue) <= 100
                or not all(cls._object_identity(k) and k[0] == owner[0] for k in queue)
                or type(copy_status) is not int or not -2**31 <= copy_status < 2**31):
            raise ValueError('invalid timer delivery')
        return dict(return_status=int(copy_status < 0), freed=queue[0], remaining=queue[1:],
                    current_candidate=copy_status >= 0 and queue[0] == owner,
                    delivered_verified=False)

    @classmethod
    def replay_fcc_copy(cls, *, previous, slot, lookup_status, current):
        """17cb40 only updates the caller's output on success. A later
        non-null explicit argument bypasses the slot-zero fallback.
        """
        if (not cls._object_identity(current)
                or any(k is not None and not cls._object_identity(k) for k in (previous, slot))
                or type(lookup_status) is not int or not -2**31 <= lookup_status < 2**31
                or lookup_status == 0 and slot is None):
            raise ValueError('invalid FCC slot copy')
        output = previous if lookup_status else slot
        return dict(output=output, explicit_argument=output is not None,
                    current_candidate=lookup_status == 0 and output == current,
                    invalidation_verified=False)

    @classmethod
    def replay_tracker_overlap(cls, *, previous, current, old_send, retry, pending,
                               cancel_result, stopped, drained, initial_queue, attempts):
        """Inject a worker still running after the pending-bit snapshot.
        The sender lock is dropped before either retry or completion.
        """
        if (not cls._object_identity(previous) or not cls._object_identity(current)
                or previous[0] != current[0] or previous == current
                or type(old_send) is not int or not -2**31 <= old_send < 2**31
                or (type(retry) is not bool if old_send else retry is not None)):
            raise ValueError('invalid tracker overlap')
        row = cls.replay_upload_timeout(request=previous, pending=pending, cancel_result=cancel_result,
                                        stopped=stopped, drained=drained, initial_queue=initial_queue,
                                        attempts=attempts, completion=None, wait=0)
        if row['cancel_called'] or row['drain_matches'] or not row['queued'] or len(attempts) >= 3:
            raise ValueError('missing outstanding worker')
        return dict(stale_completion=old_send == 0, retry_queued=retry is True,
                    completion_owner=previous if not old_send else None, reuse_verified=False)

    @staticmethod
    def replay_platform_input(*, present, cdt, parsed):
        """sbl1_hw_platform_smem after successful service lookups. The
        extraction length is not forwarded. Bound host slices independently.
        """
        if (type(present) is not bool or type(parsed) is not bool
                or cdt is not None and type(cdt) is not bytes):
            raise ValueError('invalid platform input')
        offset = None
        if present and cdt is not None:
            if len(cdt) < 18:
                raise ValueError('incomplete CDT header')
            start, size = struct.unpack_from('<HH', cdt, 14)
            if cdt[:4] == b'CDT\0' and start > 14 and size and start+size <= 1023:
                if start+size > len(cdt):
                    raise ValueError('missing CDT payload')
                offset = start
        return dict(argument_offset=offset, parse_skipped=parsed,
                    tree_lookup=not parsed and offset is None,
                    platform_verified=False)

    @staticmethod
    def replay_oem_cache(*, word, cached, requests):
        """94c6c reads the cached word even on a failed fill. None denotes
        a cache hit. A fill carries (status, observed word after the call).
        """
        if (type(word) is not int or not 0 <= word < 2**32 or type(cached) is not bool
                or type(requests) is not tuple):
            raise ValueError('invalid OEM cache')
        values = []
        for fill in requests:
            if cached:
                if fill is not None:
                    raise ValueError('unexpected OEM refresh')
            else:
                if (type(fill) is not tuple or len(fill) != 2
                        or any(type(x) is not int or not 0 <= x < 2**32 for x in fill)):
                    raise ValueError('missing OEM fill')
                status, word = fill
                cached = status < 2
            values.append(word)
        return dict(values=tuple(values), cached=cached, platform_source_verified=False)

    @staticmethod
    def replay_marker_access(*, ready, alternate, read, update):
        """One masked access to 86bd. This models the initial check or a
        subsequent invocation, never an automatic read after a write.
        read is a byte on success, None on error or a skipped transfer.
        update is the pair of observed RMW statuses, not the trim result.
        """
        if (type(ready) is not bool or type(alternate) is not bool
                or read is not None and (type(read) is not int or not 0 <= read <= 255)
                or read is not None and (not ready or alternate)):
            raise ValueError('invalid marker access')
        stub = ready and alternate
        marker = 0 if stub else None if read is None else read & 1
        # Caller supplies an update only if execution reaches 43864.
        status = None
        if update is not None:
            if marker != 0 or type(update) is not tuple:
                raise ValueError('unexpected marker update')
            if stub:
                if update:
                    raise ValueError('transfer on stub path')
            elif (not update or len(update) != (1 if update[0] else 2)
                  or any(type(v) is not int or not 0 <= v < 2**32 for v in update)):
                raise ValueError('invalid masked update')
            status = 128 if any(update) else 0
        return dict(marker=marker, skipped_io=stub or not ready, update_status=status,
                    hardware_readback_verified=False)

    @classmethod
    def replay_tracker_reset(cls, *, request, before_reset, after_reset, **upload):
        """Model one completion count reset while the outer mutex is held.
        The first completion following reset can satisfy the untagged wait.
        Identities are host observations and never come from the counter.
        """
        if (not cls._object_identity(request) or type(before_reset) is not tuple or type(after_reset) is not tuple
                or not all(cls._object_identity(k) and k[0] == request[0]
                           for k in before_reset + after_reset)):
            raise ValueError('invalid completion source')
        first = after_reset[0] if after_reset else None
        row = cls.replay_track_upload(request, completion=first, **upload)
        if bool(upload['wait']) != bool(after_reset):
            raise ValueError('inconsistent completion wait')
        return dict(row, cleared=len(before_reset), stale_wake=first is not None and first != request,
                    residual=max(0, len(after_reset)-1))

    @staticmethod
    def replay_xbl_trim(*, enabled, marker, selector, raw, trim, writes):
        """Replay after successful device selection and marker read.
        The inner helper forces bits 31:16 high before a 32-bit product.
        Writes are ordered observations only, including the final marker.
        """
        if (type(enabled) is not bool or type(marker) is not bool
                or type(trim) is not int or not 0 <= trim < 2**32
                or type(writes) is not tuple
                or any(type(v) is not int or not 0 <= v < 2**32 for v in writes)
                or selector is not None and (type(selector) is not int or not 0 <= selector <= 255)
                or raw is not None and (type(raw) is not bytes or len(raw) != 2)):
            raise ValueError('invalid trim observation')
        attempt = enabled and not marker
        if attempt != (selector is not None):
            raise ValueError('unexpected trim selector')
        index = selector & 3 if attempt else None
        if (raw is not None) != (attempt and index != 3):
            raise ValueError('unexpected trim pair')
        pair = None
        if raw is not None:
            product = ((int.from_bytes(raw, 'little')-65536) * (100+trim)) & 0xffffffff
            if ((product-100) & 0xffffffff) >= 0xff9bff39:
                signed = product if product < 2**31 else product-2**32
                # SDIV truncates toward zero. Preserve only the stored halfword.
                quotient = abs(signed)//100 * (-1 if signed < 0 else 1)
                pair = (quotient & 0xffff).to_bytes(2, 'little')
        if len(writes) != (3 if pair is not None else int(attempt)):
            raise ValueError('unexpected trim write results')
        status = 0 if not attempt else 2 if pair is None else writes[0] | writes[1]
        return dict(index=index, pair=pair, inner_status=status,
                    marker_attempted=attempt, combined_status=status | writes[-1] if attempt else 0,
                    calibration_verified=False)

    @classmethod
    def replay_external_ibat(cls, *, gate, cached_gate, previous, reads, statuses):
        """XBL 4270c gates on byte +176, independently of +184.
        Model only arguments and observed results, never register access.
        """
        row = cls.replay_xbl_sense(previous=previous, reads=reads)
        if (type(cached_gate) is not int or not 0 <= cached_gate <= 255
                or gate is not None and (type(gate) is not bytes or len(gate) != 1)
                or type(statuses) is not tuple
                or any(type(v) is not int or not 0 <= v < 2**32 for v in statuses)):
            raise ValueError('invalid IBAT configuration')
        enabled = cached_gate if gate is None else gate[0]
        if len(statuses) != (3 if enabled else 0):
            raise ValueError('unexpected IBAT operation count')
        # 73148 truncates the scale for both 73120 calls. A failed first
        # operation does not prevent the remaining two calls at 42738/4274c.
        byte = row['stored'][2] & 255
        return dict(row, enabled=bool(enabled), scale_bytes=(byte, byte) if enabled else (),
                    combined_status=statuses[0] | statuses[1] | statuses[2] if enabled else 0,
                    matches_pinned=gate == b'\0' and row['matches_pinned'],
                    independent_input_feedback=False)

    @classmethod
    def replay_smb_copy(cls, *, record, captured, owner, **wait):
        """122d0 copies a 40-byte record before the lock release. The
        host supplies the generation separately from the copied address.
        """
        if type(record) is not bytes or len(record) != 40 or not cls._object_identity(captured):
            raise ValueError('invalid timer copy')
        address, mask = struct.unpack_from('<II', record, 24)
        flags, = struct.unpack_from('<I', record, 36)
        kind = (flags >> 18) & 7
        alternate = ((flags >> 16) & 3) == 3
        direct = not alternate and kind == 1
        row = cls.replay_smb_expiry(dispatch=captured, owner=owner, notification=kind,
                                    mask=mask, **wait)
        return dict(row, direct_signal=direct,
                    alternate_callback_candidate=alternate and 1 <= kind <= 5,
                    expiry_candidate=direct and address == captured[0] and row['expiry_candidate'])

    @staticmethod
    def replay_type26_cleanup(*, prefix, steps):
        """21ed0 skips one unit on query failure. A failed remove can
        also advance the cursor without making the helper fail.
        """
        if type(prefix) is not int or not 0 <= prefix < 2**32 or type(steps) is not tuple:
            raise ValueError('invalid cleanup span')
        cursor = removed = status = 0
        for step in steps:
            if (cursor == prefix or status or type(step) is not tuple or len(step) != 3
                    or any(v is not None and (type(v) is not int or not -2**31 <= v < 2**31)
                           for v in step)):
                raise ValueError('invalid mapping cleanup step')
            query, span, result = step
            if query is None:
                raise ValueError('missing mapping query')
            if query:
                if span is not None or result is not None:
                    raise ValueError('remove after failed query')
                cursor += 1
            elif span is None or span <= 0:
                raise ValueError('missing mapping progress')
            elif span > prefix-cursor:
                if result is not None:
                    raise ValueError('remove beyond prefix')
                status = 4
            else:
                if result is None:
                    raise ValueError('missing remove result')
                cursor += span
                if result == 0:
                    removed += span
        if not status and cursor != prefix:
            raise ValueError('incomplete mapping cleanup')
        return dict(helper_status=status, removed_candidate=removed,
                    unconfirmed=prefix-removed, rollback_verified=False)

    @staticmethod
    def replay_glink_close_wake(*, head, prior_word, selected, owner_reset=False):
        """ed34, ed68, edf4 and ee28 store one word, unlike db0c. If the
        same context reaches 193c or 1b38 unchanged, r1 still holds the prior
        word. The d894 owner reset path supplies 44 for all four lists.
        """
        if (type(head) is not int or head not in (32, 36, 40, 44) or type(selected) is not bool
                or type(owner_reset) is not bool
                or type(prior_word) is not int or not 0 <= prior_word < 2**32):
            raise ValueError('invalid close wake')
        status = 9 if not owner_reset and head in (32, 36) else 44
        return dict(restored=(status, prior_word) if selected else None, handle_valid=False)

    @classmethod
    def replay_glink_waiter(cls, *, waiter_channel, current_channel, flags_match,
                            check_owner, owner_match, mask_match, priority):
        """First waiter at dac4. An index may be reissued to an old
        waiter even when the host knows the channel generation changed.
        """
        if (not all(cls._object_identity(v) for v in (waiter_channel, current_channel))
                or not all(type(v) is bool for v in (flags_match, check_owner, owner_match, mask_match))
                or type(priority) is not int or not 0 <= priority <= 255):
            raise ValueError('invalid GLINK waiter')
        allowed = owner_match and mask_match if check_owner else flags_match
        queued = priority != 255
        return dict(status=0 if allowed else 13, handle=current_channel[0] if allowed else -1,
                    enqueue_candidate=queued,
                    current_candidate=queued and allowed and waiter_channel == current_channel,
                    resumed_verified=False)

    @staticmethod
    def replay_rx_claim(*, first, timeout_running, cancel_returned):
        """The list link and delayed work refer to the same claim byte.
        A publisher waits outside the list lock before calling the client.
        """
        if (first not in ('publish', 'timeout') or type(timeout_running) is not bool
                or type(cancel_returned) is not bool
                or first == 'timeout' and (cancel_returned or not timeout_running)):
            raise ValueError('invalid registration race')
        publisher = first == 'publish'
        return dict(cancel_called=publisher, timeout_skips=publisher and timeout_running,
                    callback_flag=(0 if cancel_returned else None) if publisher else 1,
                    device_reference_verified=False)

    @classmethod
    def replay_smb_expiry(cls, *, dispatch, owner, notification, mask, **wait):
        """12350 selects the signal helper for notification type one.
        The worker also gets bit 2 at startup, independent of timer expiry.
        """
        if (not all(cls._object_identity(key) for key in (dispatch, owner))
                or type(notification) is not int or not 0 <= notification <= 7
                or type(mask) is not int or not 0 <= mask < 2**32):
            raise ValueError('invalid expiry observation')
        row = cls.replay_smb_wait(**wait)
        candidate = (notification == 1 and mask == 1 and dispatch == owner
                     and row['requests_ok'] and row['signal_helper'] and wait['wait_status'] == 0)
        return dict(row, expiry_candidate=candidate, wake_verified=False)

    @staticmethod
    def replay_xbl_sense(*, previous, reads):
        """422f8 stores only on success. In order: trim enable, trim
        value, external ADC scale and installed flag. None denotes failure.
        """
        if (type(previous) is not tuple or type(reads) is not tuple
                or len(previous) != 4 or len(reads) != 4
                or any(type(v) is not int or not 0 <= v < 2**32 for v in previous)
                or any(v is not None and (type(v) is not bytes or len(v) != 4) for v in reads)):
            raise ValueError('invalid XBL sense snapshot')
        stored = tuple(old if raw is None else int.from_bytes(raw, 'big')
                       for old, raw in zip(previous, reads))
        return dict(stored=stored, failed=tuple(i for i, v in enumerate(reads) if v is None),
                    matches_pinned=reads == (bytes(4),)*4, shunt_verified=False)

    @classmethod
    def replay_fcc_registration(cls, *, previous, requested, consumed_tree, first_status, second_status,
                                **profile):
        """17cb30 publishes only after validation. ec24 reports the second
        registration even if eb8c left the old first slot in place.
        """
        if (not cls._object_identity(requested)
                or any(v is not None and not cls._object_identity(v) for v in (previous, consumed_tree))
                or any(type(v) is not int or not -2**31 <= v < 2**31
                       for v in (first_status, second_status))):
            raise ValueError('invalid FCC tree registration')
        slot = previous if first_status else requested
        row = cls.replay_fcc_profile(**profile)
        fresh = first_status == second_status == 0 and consumed_tree == requested
        return dict(slot=slot, reported=second_status,
                    candidate=row['candidate'] if fresh else None,
                    live_selection_verified=False)

    @staticmethod
    def replay_device7_mask(*, mask, value, prior):
        """a8450 prepares a one-byte DAL transfer. No bus access."""
        if (any(type(v) is not int or not 0 <= v <= 255 for v in (mask, value))
                or prior is not None and (type(prior) is not int or not 0 <= prior <= 255)
                or mask == 255 and prior is not None):
            raise ValueError('invalid masked transfer')
        result = value if mask == 255 else None
        if prior is not None:
            result = (prior & ~mask) | (value & mask)
        return dict(read_required=mask != 255, transfer_byte=result, hardware_feedback=False)

    @staticmethod
    def replay_type26_commit(*, virtual, physical, size, alignment, results, cleanup=None):
        """Replay the 29fcc chunk loop with an observed alignment word.
        2a064 requests cleanup of the committed prefix on the first error.
        """
        if (any(type(v) is not int or not 0 <= v < 2**32
                for v in (virtual, physical, size, alignment))
                or max(virtual, physical)+size > 2**32 or type(results) is not tuple
                or any(type(v) is not int or not -2**31 <= v < 2**31 for v in results)
                or cleanup is not None and (type(cleanup) is not int or not -2**31 <= cleanup < 2**31)):
            raise ValueError('invalid mapping replay')
        done, status = 0, 0
        for result in results:
            if status or done == size:
                raise ValueError('mapping already stopped')
            bits = (virtual+done) | (physical+done) | alignment
            trailing = (bits & -bits).bit_length()-1 if bits else 32
            exponent = min(trailing, (size-done).bit_length()-1) & ~1
            status = result
            if not status:
                done += 1 << exponent
        if not status and (done != size or cleanup is not None):
            raise ValueError('inconsistent mapping completion')
        return dict(status=status, committed_prefix=done,
                    cleanup_requested=done if status else None,
                    cleanup_status=cleanup, mapping_verified=False)

    @staticmethod
    def replay_platform_publication(*, source, prior_id, allocation_status, observed):
        """Compare the versioned XBL fields with a DSP directory snapshot.
        Bytes 44..51 can come from independent lookups. Never infer them
        from the source or use a matching layout as proof of provenance.
        """
        if (type(source) is not bytes or not source or source[0] < 3
                or type(prior_id) is not int or not 0 <= prior_id < 2**32
                or type(allocation_status) is not int or not 0 <= allocation_status < 2**32
                or type(observed) is not bytes):
            raise ValueError('invalid platform observation')
        count_offset = 5 if source[0] == 3 else 6
        if len(source) <= count_offset or len(source) < count_offset+1+2*source[count_offset]:
            raise ValueError('truncated platform options')
        count = source[count_offset]
        size = 56+8*count
        fields = (prior_id or source[1], source[2] << 16 | source[3], source[4])
        pairs = source[count_offset+1:count_offset+1+2*count]
        matches = (allocation_status == 0 and len(observed) >= size
                   and struct.unpack_from('<3I', observed, 32) == fields
                   and struct.unpack_from('<I', observed, 52)[0] == count
                   and struct.unpack_from(f'<{2*count}I', observed, 56) == tuple(pairs))
        return dict(size=size, fields_match=matches, live_source_verified=False)

    @classmethod
    def replay_profiling_irq(cls, *, vector_table, pending, enabled):
        """cf4c4/cf4fc poll vector 167. The two reads are sequential."""
        bits = tuple(cls.replay_irq_wrapper(vector_table=vector_table,
                     trap_result=v)['candidate'] for v in (pending, enabled))
        return dict(valid=None not in bits, exit_candidate=bits == (0, 1),
                    independent_ocp=False, delivery_verified=False)

    @classmethod
    def replay_endpoint_reply(cls, *, reply_channel, current_channel, open_status, pending, active, reply):
        """Model a late reply across endpoint reconstruction and 144de8.
        Identity pairs include synthetic host generations. Firmware call
        sites select the current slot, without such a generation argument.
        """
        if (not all(cls._object_identity(v) for v in (reply_channel, current_channel, active, reply))
                or type(open_status) is not int or not -2**31 <= open_status < 2**31
                or type(pending) is not tuple or not all(cls._object_identity(v) for v in pending)
                or len({v[0] for v in pending}) != len(pending)):
            raise ValueError('invalid endpoint handoff')
        same_address = reply_channel[0] == current_channel[0] and active[0] == reply[0]
        stale = reply_channel != current_channel or active != reply
        # A host guard must not unlink a newer node on an address match.
        accept = open_status == 0 and not stale and active in pending
        return dict(address_alias=same_address and stale, accepted=accept,
                    remaining=tuple(x for x in pending if not accept or x != active),
                    firmware_correlation_verified=False)

    @classmethod
    def replay_fcc_profile(cls, *, published, parsed, consumed, lookup_status, option, **sample):
        """b29c4 publishes a 160-byte object before b2eb8 parses +46.
        None for lookup_status means the read preceded parse completion.
        """
        if (not all(cls._object_identity(v) and v[0] <= 2**32-160
                    for v in (published, parsed, consumed))
                or lookup_status is not None and (type(lookup_status) is not int
                    or not -2**31 <= lookup_status < 2**31)
                or lookup_status == 0 and option is None):
            raise ValueError('invalid FCC configuration')
        row = cls.replay_fcc_step(option=option, **sample)
        matches = published == parsed == consumed and lookup_status == 0
        return dict(row, profile_matches=matches and option == 0,
                    candidate=row['candidate'] if matches else None, live_selection_verified=False)

    @staticmethod
    def replay_device7_identity_bytes(*, descriptor, reads):
        """1f8d20 passes object +20 and +0 as single-byte destinations.
        Preserve only successful observations; failures leave unknowns.
        """
        if (type(descriptor) is not bytes or len(descriptor) < 21
                or type(reads) is not tuple or len(reads) != 2
                or any(v is not None and (type(v) is not int or not 0 <= v < 256) for v in reads)):
            raise ValueError('invalid descriptor reads')
        revision, subtype = reads
        return dict(revision=revision, subtype=subtype, bus=descriptor[1], controller=descriptor[4],
                    sid=descriptor[5], recognized=subtype in (50, 71),
                    route_candidate=None not in reads and subtype in (50, 71)
                    and descriptor[1] == 0 and descriptor[4:6] == bytes((0, 7)),
                    live_binding_verified=False)

    @classmethod
    def replay_slot_cancel(cls, *, active, queue, request, wait_status, same_context):
        """On result 37, 144c3c clears a matching slot. Only the other
        branch can unlink a still queued request at 144c44.
        """
        if (not cls._object_identity(request) or type(wait_status) is not int
                or not -2**31 <= wait_status < 2**31 or type(same_context) is not bool):
            raise ValueError('invalid cancellation')
        cancel = wait_status == 37 and same_context
        slot = cls.replay_request_slot(queue=(), previous=active, same_context=same_context,
                                       cancelled=request if cancel else None)
        cleared = active is not None and slot['current'] is None
        # Validate even a queue we will leave untouched.
        cls._check_request_queue(queue)
        remaining = tuple(entry for entry in queue
                          if not cancel or cleared or entry[0][0] != request[0])
        stale = slot['stale_clear'] or (remaining != queue and all(k != request for k, _ in queue))
        return dict(current=slot['current'], remaining=remaining, stale_cancel=stale,
                    reply_correlated=False)

    @staticmethod
    def replay_glink_after_close(*, trap_result, endpoint, closed, send_status, linked):
        """After trap 31 returns, 9e8c does not test its result. The
        stack node is linked before the separate +128/+144 send locks.
        """
        if (type(trap_result) is not int or not -2**31 <= trap_result < 2**32
                or type(endpoint) is not int or not 0 <= endpoint < 2**32
                or type(closed) is not bool or type(linked) is not bool
                or (endpoint and (type(send_status) is not int or not -2**31 <= send_status < 2**31))
                or (not endpoint and send_status is not None)):
            raise ValueError('invalid GLINK endpoint snapshot')
        # A nonzero endpoint wins over the +125 flag at 14edbc.
        status = send_status if endpoint else -2147482267 if closed else None
        return dict(status=status, transport_called=bool(endpoint),
                    unlink_on_error=linked and status not in (None, 0),
                    waiting=status is None or status == 0, release_verified=False)

    @staticmethod
    def replay_irq_wrapper(*, trap_result, vector_table):
        """12eec compares a signed result against one. An output store
        alone does not establish a valid sample.
        """
        if (type(trap_result) is not int or not -2**31 <= trap_result < 2**31
                or type(vector_table) is not int or vector_table not in
                (0xfe125a20, 0xfe125c20, 0xfe125e20)):
            raise ValueError('invalid interrupt wrapper')
        dispatched = vector_table != 0xfe125e20
        return dict(dispatched=dispatched, wrapper_status=0 if trap_result <= 1 else trap_result,
                    output=trap_result if trap_result <= 1 else None,
                    candidate=trap_result if dispatched and trap_result in (0, 1) else None,
                    enable_verified=False)

    @staticmethod
    def replay_warning_policy(*, panic_on_warn, limit, count, tainted, panic_mask):
        """Pinned warning with taint index 9. The limit comparison is
        unsigned and uses the incremented 32-bit counter.
        """
        if (type(panic_on_warn) is not bool
                or any(type(n) is not int or not 0 <= n < 2**32 for n in (limit, count))
                or any(type(n) is not int or not 0 <= n < 2**64 for n in (tainted, panic_mask))):
            raise ValueError('invalid warning policy')
        after = count if panic_on_warn else (count+1) & 0xffffffff
        reason = None
        if panic_on_warn:
            reason = 'panic_on_warn'
        elif after > ((limit-1) & 0xffffffff):
            reason = 'warn_limit'
        else:
            tainted |= 1 << 9
            if tainted & panic_mask:
                reason = 'panic_on_taint'
        return dict(count=after, tainted=tainted, reason=reason,
                    return_candidate=reason is None, actual_return_verified=False)

    @staticmethod
    def replay_timer_calls(*, inputs, outputs, register_status, arm_input):
        """266 uses two input transfers and up to two ordered copy-outs.
        The 272 arm request separately checks its own input transfer.
        """
        if (type(inputs) is not tuple or len(inputs) not in (1, 2)
                or type(outputs) is not tuple or len(outputs) > 2
                or any(type(v) is not bool for v in inputs+outputs+(arm_input,))
                or len(inputs) != 1+int(inputs[0])):
            raise ValueError('invalid timer transfers')
        entered = all(inputs)
        if entered:
            if (not outputs or len(outputs) != 1 + int(outputs[0])
                    or type(register_status) is not int or not -2**31 <= register_status < 2**31):
                raise ValueError('invalid registration copy-out')
        elif outputs or register_status is not None:
            raise ValueError('registration skipped after input failure')
        return dict(register_called=entered, status=register_status if entered and all(outputs) else 6,
                    arm_called=arm_input, signal_verified=False)

    @staticmethod
    def replay_fcc_step(*, read_status, sample, option):
        """1f8afc uses the output byte before checking the read status.
        b20 identifies this field as the FCC step, not input shunt gain.
        """
        if (type(read_status) is not int or not -32768 <= read_status < 32768
                or any(v is not None and (type(v) is not int or not 0 <= v < 256)
                       for v in (sample, option))
                or read_status == 0 and sample is None):
            raise ValueError('invalid FCC step observation')
        initial = None if sample is None else 50 if sample & 4 else 60
        step = {1: 50, 2: 60, 3: 120}.get(option, initial)
        status = 512 if option is None else read_status
        return dict(initial=initial, step=step, status=status, candidate=step if status == 0 else None,
                    input_feedback_verified=False)

    @classmethod
    def replay_device7_init(cls, *, site, published, cleared, constructed, observed,
                            fill_target, result, descriptor, **query):
        """1ef250 publishes before the 336-byte fill and constructor.
        A shared pointer can be reloaded at both steps. This is a host
        consistency check for the static SPMI path, not a device probe.
        """
        if (type(site) is not int or site not in (0x309b8, 0x53998)
                or any(not cls._object_identity(v) or v[0] > 2**32-336
                       for v in (published, cleared, constructed, observed))
                or type(fill_target) is not int or not 0 <= fill_target < 2**32
                or result is not None and (type(result) is not int or not -32768 <= result < 32768)
                or type(descriptor) is not bytes or len(descriptor) < 6):
            raise ValueError('invalid device 7 initialization')
        same = published == cleared == constructed == observed
        ready = (same and result == 0 and fill_target == 0x60003080
                 and descriptor[1] == 0 and descriptor[4:6] == bytes((0, 7)))
        return dict(same_object=same, route=cls.replay_device7_route(descriptor=descriptor, **query)
                    if ready else None, runtime_binding_verified=False)

    @classmethod
    def _check_request_queue(cls, queue):
        if type(queue) is not tuple:
            raise ValueError('invalid request queue')
        seen = set()
        for entry in queue:
            if (type(entry) is not tuple or len(entry) != 2 or not cls._object_identity(entry[0])
                    or entry[0][0] in seen or type(entry[1]) is not int or not -2**31 <= entry[1] < 2**31):
                raise ValueError('invalid request list')
            seen.add(entry[0][0])

    @classmethod
    def replay_request_slot(cls, *, queue, previous, cancelled, same_context):
        """144d58 selects the first strict signed minimum below INT_MAX.
        On wait result 37, 144c3c compares addresses, not generations.
        """
        if (type(queue) is not tuple or type(same_context) is not bool
                or any(v is not None and not cls._object_identity(v) for v in (previous, cancelled))):
            raise ValueError('invalid request slot')
        cls._check_request_queue(queue)
        selected, minimum = None, 2**31-1
        for entry in queue:
            if entry[1] < minimum:
                selected, minimum = entry
        slot = selected if selected is not None else previous
        clear = same_context and cancelled is not None and slot is not None and cancelled[0] == slot[0]
        return dict(selected=selected, replaced=selected is not None and previous is not None,
                    current=None if clear else slot, stale_clear=clear and cancelled != slot,
                    reply_correlated=False)

    @classmethod
    def replay_glink_drain(cls, *, pending, waiting, after_unlock, producers_stopped):
        """2dd38 signals pending nodes under the list lock. A receiver
        that already detached a node retains it outside the drain.
        """
        groups = (pending, waiting, after_unlock)
        if (type(producers_stopped) is not bool or any(type(g) is not tuple for g in groups)
                or any(not cls._object_identity(v) for g in groups for v in g)
                or any(len(set(v[0] for v in g)) != len(g) for g in groups)):
            raise ValueError('invalid GLINK drain')
        detached = tuple(v for v in waiting if v not in pending)
        return dict(wake_status=tuple((v, 39) for v in pending), outstanding=detached+after_unlock,
                    drain_candidate=not detached and not after_unlock and producers_stopped,
                    channel_release_verified=False)

    @staticmethod
    def replay_irq_query(*, base, vector, selector, address, word):
        """2088 reads an indexed word after vector validation. Neither
        selector uses the fixed first-word read of the enable path.
        """
        if (any(type(v) is not int or not 0 <= v < 2**32 for v in (base, vector, selector, address, word))
                or base % 4 or not vector):
            raise ValueError('invalid IRQ query')
        if selector > 1:
            return dict(status=12, expected=None, bit=None, delivery_verified=False)
        expected = base+(66816, 65792)[selector]+4*(vector >> 5)
        if expected > 2**32-4:
            raise ValueError('IRQ register overflow')
        return dict(status=0, expected=expected, bit=(word >> (vector & 31)) & 1
                    if address == expected else None, delivery_verified=False)

    @classmethod
    def replay_warning_handler(cls, *, saved_pc, reporter_returned, **drop):
        """For flags 0x909 a returning fb7cbc leads to result one.
        Credit the PC advance only for the matching first warning.
        """
        if (type(saved_pc) is not int or not 0 < saved_pc < 2**64 or saved_pc % 4
                or type(reporter_returned) is not bool):
            raise ValueError('invalid warning frame')
        resume = saved_pc == 0x6c274c and reporter_returned
        row = cls.replay_fw_warning(warned=False, resumed=resume, **drop)
        return dict(row, saved_after=saved_pc+4 if resume else None, actual_return_verified=False)

    @classmethod
    def replay_rx_parse(cls, *, captured, current, held, initial, parsed):
        """Parsing can span replacement. Holding the old object and
        still targeting the current object are independent observations.
        """
        if (not cls._arm64_identity(captured) or any(v is not None and not cls._arm64_identity(v)
                                                    for v in (current, held))):
            raise ValueError('invalid RX parse lifetime')
        row = cls.replay_rx_writes(target=captured, initial=initial, writes=((captured, parsed),))
        return dict(row, store_attempted=parsed is not None,
                    current_candidate=parsed is not None and captured == current == held,
                    reused=current is not None and captured != current and captured[0] == current[0])

    @staticmethod
    def replay_tracker_wait(*, stop_before, stop_during, ready, interrupted):
        """One inner wait iteration. A late stop alone does not set +40.
        The outer stop check and the task owner's join are separate.
        """
        if not all(type(v) is bool for v in (stop_before, stop_during, ready, interrupted)):
            raise ValueError('invalid tracker wait')
        action = ('return' if stop_before else 'finish_wait' if ready else
                  'unwind' if interrupted else 'schedule')
        return dict(action=action, stop_pending=stop_during and not stop_before,
                    join_verified=False)

    @classmethod
    def replay_platform_copy(cls, *, record, reloaded, payload):
        """120520 copies 20 bytes. 120560 reloads the pointer for the
        counted tail. The supplied bytes start at record +32.
        """
        if (not all(cls._object_identity(k) for k in (record, reloaded))
                or type(payload) is not bytes or not 24 <= len(payload) <= 4096-32):
            raise ValueError('invalid platform view')
        count = int.from_bytes(payload[20:24], 'little')
        fits = count <= (len(payload)-24)//8
        return dict(word=int.from_bytes(payload[:4], 'little'), count=count,
                    size_wrapped=count >= 1 << 29, tail_fits=fits,
                    copy_candidate=fits and (not count or record == reloaded),
                    writer_verified=False)

    @classmethod
    def replay_close_header(cls, *, header, capacities, published, taken, **close):
        """147334 and 147c40 decode two little-endian words. 144de8
        takes the current slot. Only host observations provide generations.
        """
        if (type(header) is not bytes or len(header) != 16
                or type(capacities) is not tuple or len(capacities) != 2
                or any(type(n) is not int or not 0 <= n < 2**32 for n in capacities)
                or not cls._object_identity(published)
                or taken is not None and not cls._object_identity(taken)):
            raise ValueError('invalid close response')
        key, status, first, second = struct.unpack('<IiII', header)
        bounded = first <= capacities[0] and second <= capacities[1]
        consumed = bounded and key != 0 and taken is not None
        row = cls.replay_close_request(request_status=status, **close) if consumed else None
        return dict(bounded=bounded, consumed=consumed, request=row,
                    matched_success=consumed and published == taken and row['close_reported_success'],
                    remote_release_verified=False)

    @classmethod
    def replay_tracker_handoff(cls, *, created, slot, joined, phase):
        """At 198474 an ERR_PTR is stored without waking a worker.
        A valid task can run before 198494 publishes the handle.
        """
        if (type(created) is not tuple or len(created) != 2
                or type(created[1]) is not int or not 0 < created[1] < 2**32
                or type(created[0]) is not int or not 0 < created[0] < 2**64
                or phase not in ('error', 'wake', 'published')
                or any(v is not None and not cls._arm64_identity(v) for v in (slot, joined))):
            raise ValueError('invalid tracker handoff')
        failed = created[0] >= 2**64-4095
        if failed != (phase == 'error') or (not failed and not cls._arm64_identity(created)):
            raise ValueError('inconsistent tracker creation')
        return dict(error_pointer=failed, wake_called=not failed,
                    store_pc=0x198474 if failed else 0x198494 if phase == 'published' else None,
                    join_candidate=phase == 'published' and slot == joined == created)

    @classmethod
    def replay_rx_writes(cls, *, target, initial, writes):
        """Replay parsed func_id_store values. A failed parse skips e3870.
        Every successful store to this address advances the host epoch.
        """
        if (not cls._arm64_identity(target) or type(initial) is not int
                or not -2**31 <= initial < 2**31 or type(writes) is not tuple):
            raise ValueError('invalid RX selector')
        epoch, selector, reused = 1, initial, False
        for item in writes:
            if (type(item) is not tuple or len(item) != 2 or not cls._arm64_identity(item[0])
                    or item[1] is not None and (type(item[1]) is not int or not -2**31 <= item[1] < 2**31)):
                raise ValueError('invalid RX write')
            owner, value = item
            if owner[0] == target[0] and value is not None:
                reused |= target != owner
                selector = value
                epoch += 1
        return dict(sample=(selector, epoch), reused=reused, unchanged=epoch == 1)

    @staticmethod
    def replay_smb_bus_exit(*, descriptor, armed, holders, waiters):
        """1fd640 checks +22 before the optional immediate reset.
        The delayed reset at 1ebfb8 belongs to bus type two only.
        """
        if (type(descriptor) is not bytes or len(descriptor) < 23 or type(armed) is not bool
                or any(type(v) is not int or v < 0 for v in (holders, waiters))):
            raise ValueError('invalid bus exit')
        immediate = descriptor[22] != 0 and armed
        delayed = descriptor[1] == 2
        return dict(immediate=immediate, delayed=delayed,
                    reset_with_users=(immediate or delayed) and bool(holders or waiters),
                    drain_verified=False)

    @classmethod
    def replay_glink_lookup(cls, *, channel, incoming, linked, aborted, **response):
        """15046c walks the receiving object's list. Reusing both
        addresses can still match across two generations.
        """
        if (not all(cls._object_identity(k) for k in (channel, incoming))
                or type(linked) is not bool or aborted is not False):
            raise ValueError('invalid receive lookup')
        row = cls.replay_glink_unlock(aborted=aborted, **response)
        hit = linked and channel[0] == incoming[0] and row['address_match']
        stale = hit and (channel != incoming or row['stale_match'])
        return dict(row, address_match=hit, stale_match=stale, signalled=hit,
                    status=row['status'] if hit else None,
                    copy_candidate=hit and not stale and row['copy_candidate'])

    @staticmethod
    def replay_item404_alternate(*, base, cursor, limit, existing):
        """a40e4 selects the forward arena. A hit consumes no new header.
        Reject malformed host views before emulating the unsigned subtraction.
        """
        if (any(type(v) is not int or not 0 <= v < 2**32 for v in (base, cursor, limit))
                or cursor > limit or base+limit > 2**32):
            raise ValueError('invalid forward arena')
        address = None
        if existing is not None:
            if (type(existing) is not tuple or len(existing) != 2
                    or any(type(v) is not int or not 0 <= v < 2**32 for v in existing)):
                raise ValueError('invalid forward record')
            start, length = existing
            if length == 8192 and base+16 <= start <= base+cursor-length:
                address = start
        elif limit-cursor >= 8208:
            address = base+cursor+16
            cursor += 8208
        return dict(address=address, cursor=cursor, reused=existing is not None and address is not None,
                    payload_verified=False)

    @classmethod
    def replay_device7_route(cls, *, descriptor, **query):
        """Only the byte-bus branch of 1ec020 is modeled here."""
        if type(descriptor) is not bytes or len(descriptor) < 6 or descriptor[1] or descriptor[5] != 7:
            raise ValueError('expected device 7 SPMI descriptor')
        slot = descriptor[4]
        return dict(controller=slot, rejection=18 if slot >= 2 else None,
                    profile=cls.replay_spmi_profile(slot=slot, **query) if slot < 2 else None)

    @classmethod
    def replay_glink_unlock(cls, *, heap, callback, lower_return, **reply):
        """Only e184 selects the traced mode-1 wrapper. A lower return
        value is discarded. None means no return was observed.
        """
        if (type(heap) is not int or not 0 < heap < 2**32-72
                or type(callback) is not int or not 0 <= callback < 2**32
                or lower_return is not None and (callback != 0xf0112184
                    or type(lower_return) is not int or not -2**31 <= lower_return < 2**31)):
            raise ValueError('invalid heap observation')
        row = cls.replay_glink_copy_reply(**reply)
        return dict(row, stale_match=row['address_match'] and reply['pending'] != reply['reply'],
                    lock_address=heap+72 if callback == 0xf0112184 else None,
                    wrapper_status=0 if lower_return is not None else None)

    @classmethod
    def replay_rx_selector_reload(cls, *, captured, current, samples, **access):
        """data_show and data_store each reload +568. Compare their
        (selector, epoch) observations with the last insertion.
        """
        if (not all(cls._arm64_identity(v) for v in (captured, current))
                or type(samples) is not tuple or len(samples) != 2
                or any(type(pair) is not tuple or len(pair) != 2 or type(pair[0]) is not int
                       or not 0 <= pair[0] < 2**31 or type(pair[1]) is not int
                       or not 0 < pair[1] < 2**32 for pair in samples)):
            raise ValueError('invalid RX dispatch')
        row = cls.replay_rx_selection(**access)
        same = captured == current and samples[0] == samples[1] == (access['inserted'], access['epochs'][-1])
        return dict(row, stable_rx130=row['stable_rx130'] and same)

    @classmethod
    def replay_irq_readback(cls, *, base, read, **registration):
        """1c78 stores the incoming r1 (base+66560). 2018 always reads
        word zero at base+66432, even for vectors in later banks.
        """
        row = cls.replay_irq_bank(**registration)
        write = row['expected_write']
        if (type(base) is not int or not 0 <= base <= 2**32-66564 or base % 4
                or write and base+66564+4*write[0] > 2**32
                or read is not None and (not row['write_seen'] or type(read) is not tuple
                    or len(read) != 2 or any(type(v) is not int or not 0 <= v < 2**32 for v in read))):
            raise ValueError('invalid interrupt readback')
        fixed = read is not None and read[0] == base+66432
        return dict(row, write_address=base+66560+4*write[0] if write else None,
                    fixed_read_seen=fixed,
                    bank_zero_bit=bool(read[1] & write[1]) if fixed and write[0] == 0 else None,
                    enable_verified=False)

    @classmethod
    def replay_fw_warning(cls, *, warned, resumed, **drop):
        """At reason 3 the first warning reaches BRK. Do not infer
        execution of the return path from the saturated value alone.
        """
        row = cls.replay_fw_put(**drop)
        if (row['warning_reason'] != 3 or type(warned) is not bool
                or (resumed is not None if warned else type(resumed) is not bool)):
            raise ValueError('invalid firmware warning path')
        return dict(row, warning_pc=None if warned else 0x6c274c,
                    continuation_pc=0x6c2788 if warned or resumed else None,
                    unlock_candidate=warned or resumed)

    @classmethod
    def replay_close_request(cls, *, dispatch, request_status, references, **close):
        """146394 samples +16 before dropping +40. A nonzero dispatch
        result wins over the request status. Neither proves remote cleanup.
        """
        if (any(type(v) is not int or not -2**31 <= v < 2**31 for v in (dispatch, request_status))
                or type(references) is not int or not 0 < references < 2**32
                or close['handle'] in (-1, 0)):
            raise ValueError('invalid remote request')
        row = cls.replay_apps_close(transport=dispatch or request_status, **close)
        return dict(row, request_refs_after=references-1, local_free_called=references == 1)

    @classmethod
    def replay_heap_pointers(cls, *, delta, root, group, **query):
        """Replay the two relative loads in 7e710 for group zero.
        A different pointer invalidates the static extent inference.
        """
        if any(type(v) is not int or not 0 <= v < 2**32 or v % 4 for v in (delta, root, group)):
            raise ValueError('invalid configuration pointer')
        row = cls.replay_heap_config(**query)
        matches = root == 0xf01035f8 and group == 0xf0101000
        return dict(row, root_slot=(4030554568+delta) % 2**32,
                    group_slot=(root+delta) % 2**32 if root else None,
                    extent_candidate=row['extent_candidate'] and matches)

    @classmethod
    def replay_item404(cls, *, base, cursor, remaining, existing, **view):
        """The a4894 allocator branch rounds size up to eight. Reuse
        checks the recorded length and field +12 before returning an address.
        """
        if (any(type(v) is not int or not 0 <= v < 2**32 for v in (base, cursor, remaining))
                or existing is not None and (type(existing) is not tuple or len(existing) != 3
                    or any(type(v) is not int or not 0 <= v < 2**32 for v in existing))):
            raise ValueError('invalid shared allocation')
        offset, size, field = existing if existing is not None else (cursor, 8192, 0)
        fits = (size == 8192 and field <= 3 and (existing is not None or remaining >= size)
                and 0 < base+offset <= 2**32-size)
        allocated = fits and existing is None
        return dict(address=base+offset if fits else None, reused=fits and not allocated,
                    cursor=cursor+size if allocated else cursor,
                    remaining=remaining-size if allocated else remaining,
                    directory=cls.replay_directory_view(allocation=base+offset, **view) if fits else None,
                    payload_verified=False)

    @classmethod
    def replay_spmi_profile(cls, *, slot, controller_generation, **query):
        """Pinned property index 23 has two 40-byte records. Both start
        at the same MMIO base. Neither base nor owner distinguishes them.
        """
        if (type(slot) is not int or slot not in (0, 1) or type(controller_generation) is not int
                or not 0 < controller_generation < 2**32):
            raise ValueError('invalid controller selection')
        offset, capacity = ((0, 896), (896, 128))[slot]
        if type(query.get('channels')) is not tuple or len(query['channels']) > capacity:
            raise ValueError('SPMI channels outside selected window')
        row = cls.replay_spmi_owner_init(devices=(0x602ef4dc, controller_generation),
                                        owner_word=3, **query)
        channel = row['lookup']['channel'] if row['lookup'] is not None else None
        return dict(row, record=0x602ef480+40*slot, initial_base=0xb000000,
                    map_index=None if channel is None else offset+channel, capacity=capacity,
                    two_maps_observed=row['mapping_candidate'] and query['maps'] == (True, True),
                    runtime_binding_verified=False)

    @classmethod
    def replay_glink_copy_reply(cls, *, pending, reply, first_size, first_more, tail_size, more, aborted):
        """36-byte opcode 73 copy. 150484 compares the stack address
        alone. Generation matching is an extra host observation.
        """
        if (not all(cls._object_identity(v) for v in (pending, reply))
                or type(aborted) is not bool
                or any(type(n) is not int or not 0 <= n < 2**31 for n in (first_size, first_more, tail_size, more))):
            raise ValueError('invalid GLINK response')
        matched = pending[0] == reply[0] and first_size >= 8 and not aborted
        length = first_size-8
        success = (matched and length <= 36 and (first_more > 0 or length == 36)
                   and tail_size == 36-length and more == 0)
        status = 0 if success else 39 if matched or aborted else None
        return dict(address_match=matched, status=status, signalled=status is not None,
                    copy_candidate=success and pending == reply, release_verified=False)

    @classmethod
    def replay_glink_free_tail(cls, *, heap_callback, returned, **tx):
        """dcb4 dispatches the optional heap +40 callback. The return
        observation belongs to this request, not its transport callback.
        """
        if heap_callback is not None and not cls._object_identity(heap_callback):
            raise ValueError('invalid heap callback')
        if returned is not None and (heap_callback is None or not cls._object_identity(returned)):
            raise ValueError('invalid heap return')
        row = cls.replay_glink_binding(**tx)
        return dict(row, heap_callback_pending=heap_callback != returned,
                    rejection_reclaimed=row['rejection_reclaimed'] and heap_callback == returned)

    @classmethod
    def replay_rx_overlap(cls, *, selected_ic, written_ic, **access):
        """Each attribute recovers the IC from its device at +152."""
        if not all(cls._arm64_identity(v) for v in (selected_ic, written_ic)):
            raise ValueError('invalid RX target')
        row = cls.replay_rx_sysfs(**access)
        shared = selected_ic[0] == written_ic[0]
        return dict(row, reused_ic=shared and selected_ic != written_ic,
                    overlap_possible=shared and not row['same_open_lock'],
                    stable_rx130=row['stable_rx130'] and selected_ic == written_ic)

    @classmethod
    def replay_tracker_shutdown(cls, *, stop_site, task, joined_worker, **trace):
        """Three direct stop calls belong to other drivers. A tracker
        join requires a separate observation before the final work drain.
        """
        if (stop_site is not None and (type(stop_site) is not int or stop_site not in
                                      (0x1190c, 0x12348, 0xacee4))
                or not cls._object_identity(trace.get('owner'))
                or not cls._arm64_identity(task) or task[0] >= 2**64-4095 or task[0] == trace['owner'][0]
                or joined_worker is not None and not cls._arm64_identity(joined_worker)):
            raise ValueError('invalid tracker stop')
        joined = joined_worker == task
        row = cls.replay_tracker_producers(joined=joined, **trace)
        return dict(row, tracker_joined=joined, retirement_candidate=row['retirement_candidate']
                    and joined and trace['barrier'] is not None)

    @classmethod
    def replay_apps_close(cls, *, site, handle, transport, output):
        """1463f0 checks the transport before consuming the four-byte reply."""
        if handle in (-1, 0):
            if transport is not None or output is not None:
                raise ValueError('remote reply without a close request')
            status = None if handle == -1 else 0
            return dict(cls.replay_apps_handle(site=site, handle=handle, close_status=status),
                        reply_received=False, status=status)
        if (type(transport) is not int or not -2**31 <= transport < 2**31
                or (output is not None if transport else type(output) is not bytes or len(output) != 4)):
            raise ValueError('invalid remote close reply')
        result = transport or int.from_bytes(output, 'little', signed=True)
        return dict(cls.replay_apps_handle(site=site, handle=handle, close_status=result),
                    reply_received=transport == 0, status=result)

    @classmethod
    def replay_irq_bank(cls, *, vector, previous, observed):
        """Registration calls 1fb4 with mode 4. A bank write and
        a subsequent read at another base do not prove delivery.
        """
        if observed is not None and (type(observed) is not tuple or len(observed) != 2
                or any(type(x) is not int or not 0 <= x < 2**32 for x in observed)):
            raise ValueError('invalid interrupt observation')
        row = cls.replay_irq_install(vector=vector, previous=previous)
        write = (vector >> 5, 1 << (vector & 31)) if row['installed'] else None
        return dict(row, expected_write=write, write_seen=write is not None and observed == write)

    @classmethod
    def replay_heap_config(cls, *, epochs, client, copied):
        """Static values through b10+231c8 and b8+25f8. Epochs refer to
        host observations of queries 21, 22 and 20 in that order.
        """
        if (type(epochs) is not tuple or len(epochs) != 3
                or any(type(n) is not int or not 0 < n < 2**32 for n in epochs)):
            raise ValueError('invalid configuration epochs')
        row = cls.replay_method78(client=client, copied=copied, mode=0, base=0xf04b45c0,
                                  length=0x478400, page=None)
        return dict(row, extent_candidate=row['extent_candidate'] and len(set(epochs)) == 1,
                    live_extent_verified=False)

    @staticmethod
    def replay_apps_handle(*, site, handle, close_status):
        """Four wrappers share the apps_remotectl comparison and reset
        their local slot even when the close helper reports failure.
        """
        if (type(site) is not int or site not in (0x1363cc, 0x147ea4, 0x1dceac, 0x1e7cf8)
                or type(handle) is not int or not -1 <= handle < 2**32-1
                or (close_status is not None if handle == -1 else
                    type(close_status) is not int or not -2**31 <= close_status < 2**31)):
            raise ValueError('invalid apps handle')
        return dict(close_called=handle != -1, local_after=-1,
                    close_reported_success=handle != -1 and close_status == 0,
                    remote_release_verified=False)

    @classmethod
    def replay_directory_view(cls, *, allocation, first_word, cached, locked, read, unlocked):
        """1cc6d0 only rewrites the displacement for an unaligned base.
        The +16 lock and unlock helpers reload the directory pointer.
        """
        if (type(allocation) is not int or not 0 < allocation <= 2**32-8192
                or type(first_word) is not int or not 0 <= first_word < 2**32
                or (cached is not None and not cls._object_identity(cached))
                or not all(cls._object_identity(k) for k in (locked, read, unlocked))):
            raise ValueError('invalid directory view')
        offset = (-allocation & 4095) or first_word
        address = cached[0] if cached else (allocation+offset) & 0xffffffff
        return dict(address=address, replaced=not locked == read == unlocked,
                    stable_page=locked == read == unlocked and locked[0] == address
                    and (cached is None or cached == locked) and address % 4096 == 0
                    and allocation <= address <= allocation+4096, payload_verified=False)

    @classmethod
    def replay_spmi_owner_init(cls, *, devices, owner_word, maps, **query):
        """Trace the two property lookups and the attempted mapping loop.
        maps=None represents a skipped loop, including failed attachment.
        """
        if (devices is not None and not cls._object_identity(devices)
                or owner_word is not None and (devices is None or type(owner_word) is not int
                                               or not 0 <= owner_word < 2**32)
                or maps is not None and (owner_word is None or type(maps) is not tuple or len(maps) > 255
                                         or any(type(x) is not bool for x in maps))):
            raise ValueError('invalid SPMI initialization')
        owner = None if owner_word is None else owner_word & 255
        published = owner is not None and (maps is None or all(maps))
        row = dict(owner=owner, published=published, attempted=maps is not None,
                   mapping_candidate=False, lookup=None)
        if published and owner < 32 and maps:
            lookup = cls.replay_device7_lookup(controller=devices, owner=owner, **query)
            row.update(lookup=lookup, mapping_candidate=lookup['stable_selection'] and owner == owner_word)
        return row

    @staticmethod
    def replay_smb_dispose(*, kind, mode, active, waiters):
        """186fe8 clears mode for kind 1. 8df4 also jumps to 80f0 even
        when trap 45 reports waiters. The caller then frees the storage.
        """
        if (any(type(v) is not int or not 0 <= v < 2**32 for v in (kind, mode, waiters))
                or type(active) is not bool):
            raise ValueError('invalid SMB disposal')
        alternate = kind != 1 and mode == 2
        return dict(helper=0x8df4 if alternate else 0x80f0, storage_free_called=True,
                    reset_helper=0x80f0, reset_with_users=active or waiters > 0,
                    exclusion_verified=False)

    @classmethod
    def replay_glink_binding(cls, *, constructed, handle, heap, header, **tx):
        """14f2c0 installs 14f3cc on one object. The d8d0..d90c
        checks are necessary only on the reviewed heap branch.
        """
        if (not cls._object_identity(constructed) or type(handle) is not int
                or not -2**31 <= handle < 2**31 or type(heap) is not int or not 0 <= heap < 65536
                or type(header) is not tuple or len(header) != 3
                or any(type(v) is not int or not 0 <= v < limit
                       for v, limit in zip(header, (65536, 65536, 2**32)))):
            raise ValueError('invalid GLINK binding')
        row = cls.replay_glink_cleanup(**tx)
        bound = handle >= 0 and constructed == tx['provider'] and row['provider_matches']
        check, flags, size = header
        padding = flags >> 8 & 31
        valid = (size >= 16+padding and padding <= 15 and not flags & 0x4000
                 and check ^ flags ^ (size & 65535) ^ (size >> 16) == heap)
        return dict(row, slot_matches=bound, heap_candidate=valid,
                    rejection_reclaimed=row['rejection_reclaimed'] and valid,
                    completion_candidate=row['completion_candidate'] and bound)

    @classmethod
    def replay_rx_sysfs(cls, *, opened, competing, **samples):
        """kernfs_fop_write_iter takes the mutex at open-file +32."""
        if not all(cls._arm64_identity(x) for x in (opened, competing)):
            raise ValueError('invalid kernfs open file')
        row = cls.replay_rx_selection(**samples)
        return dict(row, same_open_lock=opened == competing, cross_open_exclusion=False)

    @classmethod
    def replay_tracker_producers(cls, *, thread, retry, barrier, **work):
        """Compare last successful queue events with a cancellation barrier.
        Stamps are host event order, independent of the 125-tick delay.
        """
        if any(x is not None and (type(x) is not int or x < 1) for x in (thread, retry, barrier)):
            raise ValueError('invalid tracker ordering')
        pending = any(x is not None and (barrier is None or x >= barrier) for x in (thread, retry))
        return cls.replay_tracker_cancel(cancelled=barrier is not None, requeued=pending, **work)

    @staticmethod
    def replay_irq_install(*, vector, previous):
        """b3+2534 publishes only into an empty slot after locked retries."""
        if any(type(v) is not int or not 0 <= v < 2**32 for v in (vector, previous)):
            raise ValueError('invalid IRQ registration')
        status = 91 if not vector else 51 if previous else 0
        return dict(status=status, installed=not status, route=0xfe004b90 if not status else previous,
                    hardware_delivery_verified=False)

    @staticmethod
    def replay_method78(*, client, length, mode, base, page, copied):
        """Handle 4, method 78, selector 5. Model a completed configuration
        query and distinguish the method 83 copy from usable boundaries.
        """
        if (any(type(v) is not int or not 0 <= v < 2**32 for v in (client, length, mode, copied))
                or copied > 8 or mode not in range(4)
                or any(type(v) is not int or not 0 <= v < 2**32 for v in (base, page) if v is not None)
                or (page is None) != (mode not in (1, 2)) or (base is None) != (mode in (1, 2))):
            raise ValueError('invalid heap query')
        unit = 4096 if mode else 4
        size = (length+unit-1) & -unit
        start = page << 12 if page is not None else base
        end = start+size
        words = (start & 0xffffffff, end & 0xffffffff) if client == 3 else (0xffffffff,)*2
        return dict(words=words, copy_complete=copied == 8,
                    extent_candidate=client == 3 and copied == 8 and 0 < start < end < 2**32
                    and length != (1 << 32)-1107 and start % 4 == 0)

    @classmethod
    def replay_fw_insert(cls, *, private, flags, head, first, first_prev, head_next):
        """New, allocated object at 8d3640. The search bypass mask (0x90)
        differs from the insertion bypass bit (0x10). Links are ARM64 pointers.
        """
        if (not cls._arm64_identity(private) or type(flags) is not int or not 0 <= flags < 2**32
                or any(type(x) is not int or not 0 <= x < 2**64
                       for x in (head, first, first_prev, head_next))):
            raise ValueError('invalid firmware insertion')
        node = private[0]+8
        skip = bool(flags & 16)
        trap = None if skip else next((site for bad, site in (
            (head == 0, 0x6db240), (first == 0, 0x6db250),
            (first_prev != head, 0x6db264), (head_next != first, 0x6db27c),
            (node in (head, first), 0x6db230)) if bad), None)
        inserted = not skip and trap is None
        return dict(lookup_bypassed=bool(flags & 0x90), inserted=inserted, trap_site=trap,
                    links=(first, head) if inserted else (node, node),
                    published_head=node if inserted else None)

    @classmethod
    def replay_device7_lookup(cls, *, controller, reloaded, owner_after, **query):
        """216e0 and 21704 read the owner separately. A successful first
        lookup does not validate the second controller observation.
        """
        if (not all(cls._object_identity(k) for k in (controller, reloaded))
                or type(owner_after) is not int or not 0 <= owner_after < 256):
            raise ValueError('invalid controller observation')
        row = cls.replay_spmi_channels(sid=7, **query)
        issued = row['status_code'] == 0
        return dict(row, issued=issued, dispatch_owner=owner_after if issued else None,
                    stable_selection=issued and controller == reloaded and query['owner'] == owner_after)

    @classmethod
    def replay_smb_reset_waiter(cls, *, wait_status, observed_owner, contender, **state):
        """A waiter races reset after trap 32. The timeout branch drops
        its count without taking the lock. A successful wake still retries.
        """
        if type(wait_status) is not int or wait_status not in (0, 47) or not state['waiters']:
            raise ValueError('invalid SMB waiter')
        row = cls.replay_smb_transfer(**state, observed_owner=observed_owner, contender=contender)
        if not row['owner_matches'] or (wait_status == 47 and observed_owner == contender):
            raise ValueError('inconsistent SMB handoff')
        retry = wait_status == 0 and observed_owner != contender
        remaining = state['waiters'] - int(not retry)
        return dict(row, retry_pending=retry, remaining=remaining,
                    reset_with_users=bool(remaining or observed_owner is not None))

    @classmethod
    def replay_glink_cleanup(cls, *, provider, dispatched, released, **tx):
        """Method 82 on the reviewed dispatcher. A free call is only
        evidence of an attempt. Require a separate release observation.
        """
        if any(k is not None and not cls._object_identity(k) for k in (provider, dispatched, released)):
            raise ValueError('invalid GLINK copy or release observation')
        if provider is None and (dispatched is not None or tx['copy_result'] != -1 or tx['copied_bytes']):
            raise ValueError('copy without slot 36')
        row = cls.replay_glink_submit(**tx)
        bound = provider is not None and provider == dispatched
        return dict(row, provider_matches=bound,
                    rejection_reclaimed=row['inline_free'] and released == tx['allocation']
                    and not row['unexpected_callback'],
                    completion_candidate=row['completion_candidate'] and bound)

    @staticmethod
    def replay_rx_selection(*, checked, removed, inserted, epochs):
        """Sample IC +568 before, inside and between the two list sections.
        Equal values cannot rule out replacement between samples.
        """
        if (any(type(k) is not int or not 0 <= k < 2**31 for k in (checked, removed, inserted))
                or type(epochs) is not tuple or len(epochs) != 3
                or any(type(k) is not int or not 0 < k < 2**32 for k in epochs)):
            raise ValueError('invalid RX observations')
        return dict(same_selector=checked == removed == inserted,
                    stable_rx130=checked == removed == inserted == 130 and len(set(epochs)) == 1,
                    outer_lock_verified=False)

    @classmethod
    def replay_tracker_cancel(cls, *, cancelled, requeued, **work):
        """The timeout cancellation targets +0x850. Do not credit a
        different work item or a later queue generation with that drain.
        """
        if type(cancelled) is not bool or type(requeued) is not bool:
            raise ValueError('invalid work observation')
        row = cls.replay_tracker_work(**work)
        return dict(row, timeout_work_cancelled=cancelled, requeued=requeued,
                    retirement_candidate=row['retirement_candidate'] and not requeued)

    @classmethod
    def replay_timer_gate(cls, *, irq, configured, gate, **wait):
        """4b90 rejects a mismatched interrupt before sampling the clock."""
        if any(type(x) is not int or not 0 <= x < 2**32 for x in (irq, configured, gate)):
            raise ValueError('invalid timer gate')
        if irq != configured:
            return dict(matched=False, scanned=False, limit=None)
        return dict(cls.replay_timer_irq(masked=gate != 0, **wait), matched=True)

    @staticmethod
    def replay_heap_publication(*, start, end, cached, previous_end):
        """898b4 reuses the cached base even when a new pair is visible.
        Model the size store separately from suitability for L2 use.
        """
        if any(type(x) is not int or not 0 <= x < 2**32 for x in (start, end, cached, previous_end)):
            raise ValueError('invalid heap publication')
        base = cached or start
        store = bool(base and end > previous_end)
        return dict(base=base, stored_length=(end-base) & 0xffffffff if store else None,
                    usable=store and base == start and end > base,
                    cached_mismatch=bool(cached and cached != start))

    @classmethod
    def replay_fw_unlink(cls, *, private, cached, following, previous, prev_next, next_prev):
        """Model the ordered checks at 6db290 for a final reference."""
        if (not cls._arm64_identity(private)
                or any(type(x) is not int or not 0 <= x < 2**64
                       for x in (following, previous, prev_next, next_prev))):
            raise ValueError('invalid firmware links')
        node = private[0]+8
        failure = next((site for bad, site in (
            (following == 0, 0x6db2f4), (previous == 0, 0x6db304),
            (following == 0xdead000000000100, 0x6db31c),
            (previous == 0xdead000000000122, 0x6db32c),
            (prev_next != node, 0x6db340), (next_prev != node, 0x6db350)) if bad), None)
        row = cls.replay_fw_put(private=private, cached=cached, before=1, valid_links=failure is None)
        return dict(row, trap_site=failure)

    @staticmethod
    def replay_dal_registration(*, skipped, table, previous_payload, current_payload):
        """b9+37308 repeats a pair of pointer stores. Registration uses
        the first null slot, and lookup stops at the first matching group.
        Payload tags represent separate observations of the platform record.
        """
        if (type(skipped) is not tuple or len(skipped) != 2 or any(type(x) is not bool for x in skipped)
                or type(table) is not tuple or len(table) != 32
                or any(type(x) is not int or not 0 <= x < 2**32 for x in table)
                or any(x is not None and (type(x) is not int or not 0 < x < 2**32)
                       for x in (previous_payload, current_payload))):
            raise ValueError('invalid DAL registration')
        group = 0xf03d57e0
        publications = skipped.count(False)
        slot = table.index(0) if publications and 0 in table else None
        groups = list(table)
        if slot is not None:
            groups[slot] = group
        visible = groups[:groups.index(0)] if 0 in groups else groups
        return dict(publications=publications, inserted=slot,
                    first_group=visible.index(group) if group in visible else None,
                    duplicate=visible.count(group) > 1,
                    payload_changed=current_payload is not None and previous_payload != current_payload,
                    platform_writer_verified=False)

    @staticmethod
    def replay_spmi_alias(*, base, owner, channel, other_owner, other_channel, other_read):
        """One controller with stable base. Compare the selected read window
        to a second channel, including the separate write-side window.
        """
        if (type(base) is not int or not 0 <= base < 2**32 or base % 4 or type(other_read) is not bool
                or any(type(x) is not int or not 0 <= x < 32 for x in (owner, other_owner))
                or any(type(x) is not int or not 0 <= x < 1024 for x in (channel, other_channel))):
            raise ValueError('invalid SPMI window')
        status = base + 0x1440008 + (owner << 15) + (channel << 5)
        second = base + (0x1440008 + (other_owner << 15) + (other_channel << 5)
                         if other_read else 0x1500008 + (other_channel << 12))
        if max(status, second) >= 2**32:
            raise ValueError('SPMI window overflow')
        return dict(command=status-8, status=status, other_status=second,
                    alias=status == second, live_mapping_verified=False, reset_verified=False)

    @classmethod
    def replay_smb_transfer(cls, *, owner, releasing, waiters, contender, observed_owner):
        """b17+3464 unlock then trap 17. A wake does not assign ownership."""
        if (not all(cls._object_identity(k) for k in (owner, releasing, contender))
                or (observed_owner is not None and not cls._object_identity(observed_owner))
                or type(waiters) is not int or not 0 <= waiters < 2**32):
            raise ValueError('invalid SMB transfer')
        matches = owner == releasing
        return dict(owner_matches=matches, wake_one=matches and waiters > 0,
                    error_trap=None if matches else 39,
                    contender_observed=matches and observed_owner == contender,
                    drained_verified=False)

    @classmethod
    def replay_smb_alternate(cls, *, slot_present, **request):
        """Operations 2 and 3 may multiply an old +28 even on status zero."""
        if (type(slot_present) is not bool or request['operation'] not in (2, 3) or not request['matched']
                or (not slot_present and (request['written'] is not None or request['status'] != 0))):
            raise ValueError('invalid alternate SMB call')
        row = cls.replay_reply_reuse(**request)
        return dict(row, slot=156 if request['operation'] == 2 else 160,
                    input_current_verified=False, independent_trip_verified=False)

    @classmethod
    def replay_glink_submit(cls, *, copied_bytes, magic, transport, local, remote, lower, **record):
        """The service checks the sign of method 82, not the byte count.
        Channel validation takes a reference before transport dispatch.
        """
        if (type(copied_bytes) is not int or not 0 <= copied_bytes <= 36
                or type(magic) is not tuple or len(magic) != 2
                or any(type(x) is not int or not 0 <= x < 2**32 for x in magic)
                or any(type(x) is not int or not 0 <= x < 256 for x in (transport, local, remote))
                or type(record['copy_result']) is not int):
            raise ValueError('invalid GLINK submission')
        submitted = record['copy_result'] >= 0
        acquired = submitted and magic == (0x6e496c47,)*2 and (transport, local, remote) == (2, 3, 2)
        if not acquired and lower is not None:
            raise ValueError('transport result without dispatch')
        status = lower if acquired else (-6 if submitted else None)
        row = cls.replay_glink_tx73(tx_result=status, **record)
        return dict(row, reference_taken=acquired, copy_complete=submitted and copied_bytes == 36,
                    completion_candidate=row['completion_candidate'] and copied_bytes == 36)

    @classmethod
    def replay_tracker_work(cls, *, site, captured, current, completed, **tracker):
        """The field lock in the multi-break worker follows its global load."""
        if (type(site) is not int or site not in (0x1a0930, 0x1a161c, 0x1a1d9c, 0x1a2740)
                or not cls._object_identity(captured) or type(completed) is not bool
                or (current is not None and not cls._object_identity(current))):
            raise ValueError('invalid tracker work')
        row = cls.replay_tracker_aliases(slot=current, **tracker)
        pending = not completed and captured[0] == tracker['owner'][0]
        return dict(row, pending_access=pending, field_lock=site == 0x1a1d9c,
                    retirement_candidate=row['retirement_candidate'] and not pending)

    @classmethod
    def replay_resolver_route(cls, *, extended, scalar, **request):
        """Only the two reviewed layouts, each declaring two inputs and two outputs."""
        if type(extended) is not bool or type(scalar) is not int or not 0 <= scalar < 2**32:
            raise ValueError('invalid resolver selector')
        selector = (scalar >> 24) & 31
        if selector != (2 if extended else 0) or scalar & 0xffffff != 0x020200:
            raise ValueError('different resolver layout')
        row = cls.replay_resolver_input(site=0x1510e8 if extended else 0x150e34, **request)
        return dict(row, service='remotectl1' if extended else 'remotectl')

    @classmethod
    def replay_timer_irq(cls, *, tick, secondary, masked, **wait):
        """The interrupt path samples s57:56 then compares against tick+1.
        A skipped secondary list is not traversed during this interrupt.
        """
        if (type(tick) is not int or not 0 <= tick < 2**64
                or type(secondary) is not bool or type(masked) is not bool):
            raise ValueError('invalid timer interrupt')
        limit = (tick+1) % 2**64
        scanned = not (secondary and masked)
        row = cls.replay_mutex_race(now=limit, timer_scanned=scanned, **wait)
        return dict(row, limit=limit, scanned=scanned)

    @classmethod
    def replay_l2_heap(cls, *, raw, length, **lock):
        """Heap alignment at 39c88 and L2 alignment at 127dd8 are distinct."""
        if (any(type(x) is not int or not 0 < x < 2**32 for x in (raw, length))
                or raw+length > 2**32):
            raise ValueError('invalid heap extent')
        base = (raw+15) & ~15
        row = cls.replay_l2_initial(base=base, **lock)
        fits = raw <= row['initial_end'] and row['initial_end']+row['locked_bytes'] <= raw+length
        return dict(row, heap_base=base, inside_heap=fits, paired=row['paired'] and fits)

    @staticmethod
    def replay_resolver_input(*, site, sizes, name, capacity):
        """Both request layouts check the last declared byte. Preserve
        the distinction between a terminated span and the C string read by 148170.
        """
        if (type(site) is not int or site not in (0x150e34, 0x1510e8)
                or type(sizes) is not bytes or len(sizes) < 8 or type(name) is not bytes
                or type(capacity) is not int or not 0 <= capacity < 2**32):
            raise ValueError('invalid resolver input')
        count = int.from_bytes(sizes[:4], 'little')
        output = int.from_bytes(sizes[4:8], 'little')
        fits = 0 < count <= len(name) and name[count-1] == 0 and output <= capacity
        length = name.find(b'\0', 0, count) if fits else None
        return dict(span_valid=fits, effective_length=length, embedded_zero=fits and length != count-1,
                    trace_invocation_verified=False)

    @classmethod
    def replay_tracker_aliases(cls, *, monitor_slot, **tracker):
        """The initialization rollback clears monitor +216. Device +168
        and the global slot are separate references.
        """
        if monitor_slot is not None and not cls._object_identity(monitor_slot):
            raise ValueError('invalid monitor slot')
        row = cls.replay_tracker_revoke(**tracker)
        return dict(row, monitor_slot_clear=monitor_slot is None,
                    retirement_candidate=row['retirement_candidate'] and monitor_slot is None)

    @classmethod
    def replay_smb_measurement(cls, *, slot, low, high, statuses, same_sample):
        """Subtype 75, after the bit-1 gate. Only slot 152 has a candidate
        input-current scale. Even one coherent pair cannot identify the shunt.
        """
        binding = {152: (0, 0x3664), 156: (2, 0x3677), 160: (1, 0x3675)}
        if (type(slot) is not int or slot not in binding or type(same_sample) is not bool
                or type(statuses) is not tuple or len(statuses) != 2
                or any(type(x) is not int or not 0 <= x <= 65535 for x in statuses)
                or any(type(x) is not int or not 0 <= x <= 255 for x in (low, high))):
            raise ValueError('invalid SMB pair')
        index, reg = binding[slot]
        valid = same_sample and not any(statuses)
        current = cls.replay_smb_branch(low, high)['candidate_ma'] if valid and index == 0 else None
        return dict(descriptor=index, registers=(reg, reg+1), candidate_ma=current,
                    independent_trip_verified=False, shunt_verified=False, release_allowed=False)

    @classmethod
    def replay_platform_proxy(cls, *, published, invoked, device_id, table, maximum, **directory):
        """Method 129 creates a handle. Method 137 indexes its DAL table
        at 137 - 128, including the descriptor's upper bound.
        """
        if (not all(cls._object_identity(k) for k in (published, invoked))
                or any(type(x) is not int or not 0 <= x < 2**32 for x in (device_id, table))
                or type(maximum) is not int or not 0 <= maximum < 2**31):
            raise ValueError('invalid DAL proxy')
        row = cls.replay_dal_directory(**directory)
        bound = (published == invoked and row['proxy_method'] == 137 and device_id == 0x2000139
                 and table == 0xf036cbf8 and maximum == 14)
        return dict(row, slot=9 if maximum >= 9 else None, binding_matches=bound,
                    platform_candidate=bound and row['record_matches'], service_verified=False)

    @classmethod
    def replay_device7_poll(cls, *, command, completion, before, samples, fallback_bit=None):
        """Host tags are independent observations, never inferred from a delay."""
        if (not cls._object_identity(command)
                or (completion is not None and not cls._object_identity(completion))):
            raise ValueError('invalid SPMI identity')
        row = cls.replay_adsp_spmi_chunk(before, samples, fallback_bit=fallback_bit)
        if not row['submitted'] and completion is not None:
            raise ValueError('completion without command')
        return dict(row, delay_calls=row['polls'], software_clear_seen=False,
                    tagged_copy=row['data_copy_path'] and command == completion,
                    independent_trip_verified=False)

    @classmethod
    def replay_smb_holder(cls, *, holder, returned, queued_at_check, **cleanup):
        """Trap 45 samples a wait queue. The owner can still be active,
        and a waiter can arrive after the lookup releases k0lock.
        """
        if (type(queued_at_check) is not bool
                or any(k is not None and not cls._object_identity(k) for k in (holder, returned))
                or (holder is None and returned is not None)):
            raise ValueError('invalid SMB owner')
        row = cls.replay_smb_reset(**cleanup)
        reset = row['delay_argument'] is not None
        active = holder != returned
        return dict(row, queue_observed=queued_at_check if reset else None,
                    holder_pending=active, reset_with_users=row['reset_with_users'] or (reset and active))

    @classmethod
    def replay_glink_tx73(cls, *, source, copied, allocation, copy_result, tx_result, callback):
        """After a successful 52-byte allocation, the 36-byte source and
        the service's TX record have independent lifetimes. tx_result is
        the lower transport return at 20aac, before signed-byte narrowing.
        """
        if (not all(cls._object_identity(k) for k in (source, copied, allocation))
                or type(copy_result) is not int or not -2**31 <= copy_result < 2**31
                or ((type(tx_result) is not int or not -2**31 <= tx_result < 2**31)
                    if copy_result >= 0 else tx_result is not None)
                or (callback is not None and (type(callback) is not tuple or len(callback) != 2
                    or type(callback[0]) is not int or callback[0] not in (2, 9)
                    or not cls._object_identity(callback[1])))):
            raise ValueError('invalid GLINK TX record')
        status = None if tx_result is None else ((tx_result + 128) & 255) - 128
        accepted = copy_result >= 0 and status == 0
        paired = accepted and callback is not None and callback[1] == allocation
        return dict(allocated_bytes=52, source_matches=source == copied, accepted=accepted, tx_status=status,
                    inline_free=not accepted, callback_free_candidate=paired,
                    completion_candidate=paired and callback[0] == 2 and source == copied and tx_result == 0,
                    unexpected_callback=callback is not None and not paired,
                    peer_read_verified=False, release_allowed=False)

    @staticmethod
    def replay_rx_registration(*, checked, removed, stored, valid, linked):
        """Three loads of IC +568 span deletion, validation and allocation."""
        if (any(type(i) is not int or not -2**31 <= i < 2**31 for i in (checked, removed))
                or type(valid) is not bool or type(linked) is not bool
                or ((type(stored) is not int or not -2**31 <= stored < 2**31)
                    if valid else stored is not None or linked)):
            raise ValueError('invalid RX registration')
        return dict(removed_rx=removed == 130, published_rx=linked and stored == 130,
                    stable_rx=linked and checked == removed == stored == 130,
                    physical_event_verified=False)

    @classmethod
    def replay_mutex_race(cls, *, first, timer_scanned=True, **wait):
        """Compare both serial orders. Wake-one unlinks the head timer
        before removing the waiter. A stale timer cannot remove a new owner.
        """
        if first not in ('wake', 'timeout') or type(timer_scanned) is not bool:
            raise ValueError('invalid waiter order')
        row = cls.replay_wait_expiry(**wait)
        order = row['order']
        if not timer_scanned or (first == 'wake' and order[0] == wait['current']):
            row.update(after_timeout=order, timeout_status=None, wake_matches=order[0] == wait['wake'])
        ready = row['after_timeout']
        return dict(row, woken=ready[0] if ready else None, remaining=ready[1:],
                    timer_cancelled=row['timeout_status'] is None and order[0] == wait['current']
                    and row['timer_matches'] and wait['deadline'] != 2**64-1)

    @classmethod
    def replay_l2_initial(cls, *, base, cached, end, **pair):
        """b9+127dc4, empty count. A failed first lock may leave a cached base."""
        if any(type(n) is not int or not 0 <= n < 2**32 for n in (base, cached, end)):
            raise ValueError('invalid L2 cursor')
        aligned = ((cached or base)+63) & ~63
        if not aligned or aligned >= 2**32:
            raise ValueError('invalid L2 alignment')
        cursor = end if cached else aligned
        if not cursor or cursor % 64:
            raise ValueError('invalid empty L2 cursor')
        row = cls.replay_l2_pair(start=cursor, **pair)
        consistent = cursor == aligned and (not cached or cached == base)
        return dict(row, initialized=not cached, initial_end=cursor, cursor_matches=consistent,
                    paired=row['paired'] and consistent, end_consistent=row['end_consistent'] and consistent)

    @classmethod
    def replay_fw_put(cls, *, private, cached, before, valid_links):
        """8d3744 operates on the private object rather than the filename.
        Invalid list links reach a report and BRK in 6db284. Stop there.
        """
        if (not all(cls._arm64_identity(k) for k in (private, cached))
                or type(before) is not int or not 0 <= before < 2**32
                or (type(valid_links) is not bool if before == 1 else valid_links is not None)):
            raise ValueError('invalid firmware reference drop')
        final = before == 1
        invalid = before == 0 or before >= 2**31
        # 8d388c uses warning reason 3. 6c2688 restores saturation
        # before the once-only warning branch at 6c2734.
        return dict(final=final, ref_after=0xc0000000 if invalid else before-1,
                    warning_reason=3 if invalid else None, validation_trap=final and not valid_links,
                    poisoned=final and valid_links, links_repaired=final and valid_links,
                    cache_removal_candidate=final and valid_links and private == cached,
                    invalid_reference=invalid,
                    firmware_release_verified=False, release_allowed=False)

    @classmethod
    def replay_dal_directory(cls, *, records, observed, **call):
        """The lookup compares at most 11 bytes. A record header can
        precede payload publication. Replay the proxy output independently.
        """
        if (type(records) is not tuple or not cls._object_identity(observed)
                or any(type(r) is not tuple or len(r) != 4 for r in records)):
            raise ValueError('invalid DAL directory')
        left, match = 4096, None
        for owner, size, name, word in records:
            if (not cls._object_identity(owner) or type(size) is not int or size % 16
                    or not 32 <= size <= left or type(name) is not bytes or len(name) > 12
                    or (word is not None and (size < 52 or type(word) is not int or not 0 <= word < 2**32))):
                raise ValueError('invalid DAL record')
            left -= size
            if match is None and name[:11] == b'DAL_PLATFORM_INFO'[:11]:
                match = owner, word
        row = cls.replay_platform_output(**call)
        consistent = (match is not None and match[0] == observed and match[1] is not None
                      and row['output_candidate'] and row['platform'] == match[1])
        return dict(row, record_matches=consistent, publisher_verified=False)

    @classmethod
    def replay_device7_epoch(cls, *, bus, completions, reads, **config):
        """Each completion carries bus identity and request/returned tokens."""
        if (not cls._object_identity(bus) or type(completions) is not tuple or type(reads) is not tuple
                or len(completions) != len(reads) or any(type(c) is not tuple or len(c) != 3
                or not all(cls._object_identity(key) for key in c) for c in completions)):
            raise ValueError('invalid device 7 completions')
        row = cls.replay_device7_reads(reads=reads, **config)
        fresh = (row['complete_reads'] and len({c[1] for c in completions}) == len(reads)
                 and all(owner == bus and sent == received for owner, sent, received in completions))
        return dict(row, route_candidate=row['route_candidate'] and fresh,
                    completion_matches=fresh, hardware_freshness_verified=False)

    @classmethod
    def replay_smb_reset(cls, *, enabled, waiting, **exit_args):
        """The +338 gate selects a delay and reset before array cleanup."""
        if type(enabled) is not bool or type(waiting) is not int or waiting < 0:
            raise ValueError('invalid SMB reset')
        row = cls.replay_smb_array_exit(**exit_args)
        return dict(row, delay_argument=1000000 if enabled else None,
                    reset_with_users=enabled and bool(waiting or row['outstanding_readers']),
                    exclusion_verified=False)

    @classmethod
    def replay_reply_reuse(cls, *, operation, matched, in_flight, **reply):
        """Carry the actual stored +28 word across requests. A failed
        address match or unknown operation skips the multiply entirely.
        """
        if (type(operation) is not int or not 0 <= operation < 2**32 or type(matched) is not bool
                or type(in_flight) is not bool):
            raise ValueError('invalid opcode 73 request')
        row = cls.replay_smb139x_reply(**reply)
        early = 513 if not matched else 514 if operation not in (1, 2, 3) else None
        if early is not None:
            if reply['status'] != early or reply['written'] is not None:
                raise ValueError('inconsistent early reply')
            row['reply_word'] = reply['previous'] if row['owner_matches'] else None
        return dict(row, candidate=row['candidate'] and not in_flight,
                    overlapping=in_flight, early_status=early)

    @classmethod
    def replay_rx_event_source(cls, *, physical, override, **irq):
        """Function 130, validated item zero replaces the getter result."""
        if override is not None and (type(override) is not int or not 0 <= override < 2**64):
            raise ValueError('invalid RX item')
        if override is not None and physical is not None:
            raise ValueError('override bypasses getter')
        code = physical if override is None else override & 0xffffffff
        row = cls.replay_p9415_irq(code=code, **irq)
        return dict(row, overridden=override is not None,
                    event_matches=row['event_matches'] and override is None)

    @classmethod
    def replay_wait_expiry(cls, *, now, deadline, timer, current, **queue):
        """b4+49dc compares unsigned ticks. Only model a live queue member."""
        if (not all(cls._object_identity(k) for k in (timer, current))
                or any(type(t) is not int or not 0 <= t < 2**64 for t in (now, deadline))):
            raise ValueError('invalid timeout')
        row = cls.replay_mutex_wait(**queue)
        order = row['order']
        if current not in order:
            raise ValueError('absent waiter')
        expired = timer == current and deadline != 2**64-1 and now >= deadline
        rest = tuple(k for k in order if not expired or k != current)
        return dict(row, after_timeout=rest, timeout_status=47 if expired else None,
                    wake_matches=bool(rest) and rest[0] == queue['wake'], timer_matches=timer == current)

    @classmethod
    def replay_fw_lookup(cls, *, flags, name, entries, selected):
        """Normal reference path of 8d3548. Cache key is the firmware name.
        A shared private object does not establish callback ownership.
        """
        if (type(flags) is not int or not 0 <= flags < 2**32 or not cls._arm64_identity(selected)
                or type(entries) is not tuple or any(type(e) is not tuple or len(e) != 3 for e in entries)):
            raise ValueError('invalid firmware lookup')
        if any(type(n) is not bytes or not n or b'\0' in n for n in [name]+[e[0] for e in entries]):
            raise ValueError('invalid firmware name')
        hit = None
        for key, private, refs in entries:
            if not cls._arm64_identity(private) or type(refs) is not int or not 0 <= refs < 2**32:
                raise ValueError('invalid firmware cache entry')
            if not flags & 0x90 and hit is None and key == name:
                hit = private, refs
        # 8d3714 retries the exclusive increment. 6c2688 saturates
        # an increment from zero or a signed overflow even on a cache hit.
        bad = hit is not None and not 0 < hit[1] < 0x7fffffff
        after = None if hit is None else (0xc0000000 if bad else hit[1]+1)
        return dict(shared=hit is not None, ref_after=after, saturated=bad,
                    wait_candidate=hit is not None and hit[0] == selected
                    and 0 < hit[1] < 0x7fffffff, firmware_release_verified=False, release_allowed=False)

    @staticmethod
    def replay_platform_output(*, attach, cached, method, output, prior):
        """b17+ab220 consumes the word even if the provider returned an error.
        The -82 fallback selects a proxy. Neither ABI proves live selection.
        """
        if (type(cached) is not bool or type(attach) is not tuple
                or any(type(x) is not int or not -2**31 <= x < 2**31 for x in attach)
                or (len(attach) != (0 if cached else 2 if attach[:1] == (-82,) else 1))
                or any(x is not None and (type(x) is not int or not 0 <= x < 2**32)
                       for x in (prior, output))):
            raise ValueError('invalid platform attach')
        attached = cached or attach[-1] == 0
        if ((type(method) is not int or not -2**31 <= method < 2**31) if attached
                else method is not None or output is not None):
            raise ValueError('invalid platform call')
        return dict(platform=(output if output is not None else prior) if attached else 0,
                    proxy_method=137 if attached and not cached and attach[0] == -82 else None,
                    output_candidate=attached and method == 0 and output is not None,
                    live_selection_verified=False)

    @classmethod
    def replay_device7_reads(cls, *, provider, reads, **array):
        """Single-byte bus type zero. Each observation supplies the requested
        register, provider result, transferred length and resulting byte.
        The wrapper truncates status to eight bits and ignores length.
        """
        if type(reads) is not tuple or len(reads) not in (2, 3):
            raise ValueError('invalid device 7 reads')
        registers = [0x103, 0x105]
        statuses = []
        full = True
        for index, item in enumerate(reads):
            if type(item) is not tuple or len(item) != 4:
                raise ValueError('invalid bus observation')
            reg, result, count, byte = item
            if (index >= len(registers) or type(reg) is not int or reg != registers[index]
                    or type(result) is not int or not -2**31 <= result < 2**32
                    or type(count) is not int or count not in (0, 1)
                    or type(byte) is not int or not 0 <= byte <= 255):
                raise ValueError('unexpected device 7 transaction')
            statuses.append(512 if result & 255 else 0)
            full = full and result == 0 and count == 1
            if index == 1 and byte in (50, 71):
                registers.append(0x26a0 if byte == 50 else 0x4f43)
        if len(reads) != len(registers):
            raise ValueError('missing configuration read')
        source = cls.replay_platform_output(**provider)
        if source['platform'] is None:
            raise ValueError('unknown platform output')
        row = cls.replay_smb139x_config(platform=source['platform'],
                platform_status=int(not source['output_candidate']), subtype=reads[1][3],
                config_byte=reads[2][3] if len(reads) == 3 else None, read_status=tuple(statuses), **array)
        return dict(row, complete_reads=full, route_candidate=row['route_candidate'] and full,
                    independent_trip_verified=False, shunt_verified=False)

    @classmethod
    def replay_smb_array_exit(cls, *, platform, owner, children, clear, free, revoke, readers):
        """Compare three independent global loads and the final slot contents.
        Child statuses are supplied only for ready objects with a +324 method.
        """
        if (type(platform) is not int or platform not in (1, 8, 11, 21, 31, 34)
                or not all(cls._object_identity(x) for x in (owner, clear, free, revoke))
                or type(children) is not tuple or len(children) != 3
                or any(x is not None and (type(x) is not int or not -32768 <= x <= 32767)
                       for x in children)
                or type(readers) is not int or readers < 0):
            raise ValueError('invalid array exit')
        same = owner == clear == free == revoke
        return dict(entry=0x851e0 if platform in (11, 31) else 0x85130,
                    cleared_bytes=1080, same_owner=same, child_error=any(children),
                    heap_path=0x60332ed8 < free[0] < 0x603d3ed8,
                    reported_status=0, outstanding_readers=readers,
                    retirement_verified=False, release_allowed=False)

    @classmethod
    def replay_reply_transport(cls, *, endpoint, current, transition, intents, result, **reply):
        """Opcode 73 uses QDI method 260. Opening sets the send flag before
        posting up to six intents. A zero low byte does not confirm delivery.
        """
        if (not cls._object_identity(endpoint) or not cls._object_identity(current)
                or type(transition) is not int or transition not in (0, 1, 2)
                or type(intents) is not tuple
                or any(type(x) is not int or not 0 <= x <= 255 for x in intents)
                or (transition == 0 and (not 1 <= len(intents) <= 6
                    or any(intents[:-1]) or (len(intents) < 6 and not intents[-1])))
                or (transition != 0 and intents)
                or ((type(result) is not int or not -2**31 <= result < 2**32)
                    if transition == 0 else result is not None)):
            raise ValueError('invalid reply transport')
        row = cls.replay_smb139x_reply(**reply)
        status = result & 255 if transition == 0 else 1
        return dict(row, method=260 if transition == 0 else None,
                    send_status=status-256 if status >= 128 else status,
                    endpoint_matches=endpoint == current,
                    candidate=row['candidate'] and endpoint == current and result == 0 and not any(intents),
                    release_allowed=False)

    @classmethod
    def replay_p9415_irq(cls, *, posted, observed, queued, code, flag):
        """Physical event 4 at 2371dc, VIRQ 20. The queued handler reads
        the current event code. None denotes a failed event read.
        """
        if (not all(cls._object_identity(x) for x in (posted, observed))
                or type(queued) is not bool or type(flag) is not bool
                or (code is not None and (type(code) is not int or not 0 <= code < 2**32))):
            raise ValueError('invalid P9415 event')
        return dict(virq=20, posted_code=4, mode_query=code == 1, cancel_requested=code == 4 and flag,
                    event_matches=queued and code == 4 and posted == observed,
                    drained=False, hardware_verified=False)

    @classmethod
    def replay_tracker_revoke(cls, *, owner, slot, readers, joined, drained, monitor_detached=None):
        """A stale non-null global can outlive the monitor's +216 object.
        None represents separately observed revocation before the free.
        """
        if (not cls._object_identity(owner) or (slot is not None and not cls._object_identity(slot))
                or type(readers) is not int or readers < 0
                or type(joined) is not bool or type(drained) is not bool):
            raise ValueError('invalid tracker retirement')
        if monitor_detached is not None and type(monitor_detached) is not bool:
            raise ValueError('invalid monitor detach')
        return dict(monitor_detached=monitor_detached, global_revoked=slot is None, aliases_freed_address=slot is not None and slot[0] == owner[0],
                    retirement_candidate=slot is None and readers == 0 and joined and drained and monitor_detached is not False,
                    release_allowed=False)

    @classmethod
    def replay_mutex_wait(cls, *, address, ssr, expected, loaded, arrivals, wake):
        """Trap 32 normal wait and trap 17 wake-one path. The bucket uses
        address and SSR bits. Equal priorities preserve insertion order.
        """
        if (any(type(x) is not int or not 0 <= x < 2**32 for x in (address, ssr, expected, loaded))
                or not address or address % 8 or type(arrivals) is not tuple
                or (wake is not None and not cls._object_identity(wake))):
            raise ValueError('invalid mutex observation')
        waiting = {}
        for item in arrivals:
            if (type(item) is not tuple or len(item) != 2 or not cls._object_identity(item[0])
                    or item[0] in waiting or type(item[1]) is not int or not 0 <= item[1] <= 255):
                raise ValueError('invalid mutex waiter')
            waiting[item[0]] = item[1]
        if expected != loaded and waiting:
            raise ValueError('changed word bypasses insertion')
        order = tuple(sorted(waiting, key=waiting.get))
        return dict(bucket=((address >> 3) & 255) ^ ((ssr >> 8) & 127), order=order,
                    wake_matches=bool(order) and order[0] == wake, acquisition_verified=False)

    @classmethod
    def replay_l2_pair(cls, *, start, size, release, lock_status, unlock_status):
        """Zero-address allocator path starting empty. The capped branch at
        127e24 sets length but does not advance the end in that block.
        """
        if (type(start) is not int or not 0 < start < 2**32
                or any(type(x) is not int or not 0 < x < 2**31 for x in (size, release))
                or start % 64 or start+min(size, 524288) >= 2**32
                or type(lock_status) is not int or not -2**31 <= lock_status < 2**31):
            raise ValueError('invalid L2 pair')
        size_used = min(size, 524288)
        lock = cls.replay_l2_trap(operation=8, address=start, length=size_used)
        if lock['trap'] is None and lock_status != lock['wrapper_status']:
            raise ValueError('inconsistent lock wrapper')
        end = start if size > size_used else start+size_used
        amount = min(release, size_used)
        attempted = not lock_status and (release > size_used or end > release)
        if ((type(unlock_status) is not int or not -2**31 <= unlock_status < 2**31)
                if attempted else unlock_status is not None):
            raise ValueError('invalid unlock result')
        address = (end-amount) & 0xffffffff if attempted else None
        if attempted:
            unlock = cls.replay_l2_trap(operation=9, address=address, length=amount)
            if unlock['trap'] is None and unlock_status != unlock['wrapper_status']:
                raise ValueError('inconsistent unlock wrapper')
        remaining = 0 if lock_status else size_used
        if attempted and not unlock_status:
            remaining -= amount
            end = address if remaining else 0
        return dict(remaining=remaining, end_after=end if not lock_status else None,
                    end_consistent=not lock_status and end == (start+remaining if remaining else 0),
                    locked_bytes=0 if lock_status else size_used, release_address=address,
                    paired=attempted and not unlock_status and address == start and amount == size_used,
                    release_verified=False)

    @classmethod
    def replay_fw_completion(cls, *, site, waiter, signal, state, registered, invoked, private):
        """Completion +32 and state +64 belong to the private object.
        The asynchronous +80 callback and its +72 context are another pair.
        """
        states = {0x8d3cfc: 3, 0x8d3fdc: 2, 0x8d4d54: 3, 0x8d4f20: 3, 0x8d4f5c: 2}
        if (type(site) is not int or site not in states or type(state) is not int or state not in range(4)
                or not all(cls._arm64_identity(x) for x in (waiter, signal, private))
                or any(type(pair) is not tuple or len(pair) != 2
                       or not all(cls._arm64_identity(x) for x in pair) for pair in (registered, invoked))):
            raise ValueError('invalid firmware completion')
        same = waiter == signal == private and registered == invoked
        return dict(published=states[site], same_owner=same, completion_candidate=same and states[site] == state == 2,
                    firmware_release_verified=False, release_allowed=False)

    @classmethod
    def replay_smb139x_config(cls, *, platform, platform_status, subtype, config_byte,
                              read_status, existing, allocated):
        """Device 7 constructor tail and qrd_smb[_2S]_init entry. Bytes
        are observed outputs, even if the underlying read returned an error.
        The cached platform handle path ignores the method's return value.
        """
        if (type(platform) is not int or not 0 <= platform < 2**32
                or type(platform_status) is not int or not -2**31 <= platform_status < 2**31
                or type(subtype) is not int or not 0 <= subtype <= 255
                or type(read_status) is not tuple or len(read_status) != (3 if subtype in (50, 71) else 2)
                or any(type(x) is not int or not 0 <= x <= 65535 for x in read_status)
                or (type(config_byte) is not int or not 0 <= config_byte <= 255
                    if subtype in (50, 71) else config_byte is not None)
                or (existing is not None and not cls._object_identity(existing))):
            raise ValueError('invalid configuration observations')
        register, config = None, 0
        if subtype == 71:
            register, config = 0x4f43, (1, 0, 2, 0)[config_byte >> 6]
        elif subtype == 50:
            register, config = 0x26a0, config_byte & 1
        status = 0 if register is not None else 513
        if register is not None:
            for value in read_status:
                status |= value
        entry = None
        if platform in (11, 31):
            entry = 0x84750 if config == 1 else 0x84c30
        elif platform in (1, 8, 21, 34):
            entry = 0x83860 if config == 1 else 0x83b90
        pair = entry in (0x84750, 0x84c30)
        if allocated is not None and (not pair or existing is not None or not cls._object_identity(allocated)):
            raise ValueError('unexpected array allocation')
        # Publication precedes the bulk clear. Neither a pre-existing pointer
        # nor a new allocation proves that any child has reached +22.
        failure = (512 if existing is not None else 517 if allocated is None else None) if pair else None
        return dict(register=register, config24=config, config_status=status, entry=entry,
                    array=existing or allocated, array_failure=failure,
                    route_candidate=pair and not platform_status and not status and failure is None,
                    live_selection_verified=False, release_allowed=False)

    @staticmethod
    def replay_smb139x_gate(*, subtype, status, value):
        """Slot 140 at 1f21f0 returns zero on read failure. The caller
        can then proceed to operation 1 despite a missing gate observation.
        """
        if (type(subtype) is not int or subtype not in (53, 57, 84, 89, 90, 91)
                or type(status) is not int or not 0 <= status <= 65535
                or (value is not None if status else type(value) is not int or not 0 <= value <= 255)):
            raise ValueError('invalid gate read')
        # Subtype 84 skips the base assignment on this constructor branch.
        # +1f03cc normalizes subtype 90/91 to 89. Slot 136 writes
        # the very same bit, so it cannot establish an independent trip.
        normalized = 89 if subtype in (90, 91) else subtype
        base = {53: 0x2600, 57: 0x2600, 89: 0x2300}.get(normalized)
        mask = 0 if status else value & 2
        return dict(register=None if base is None else base+114, slot140=mask,
                    may_query=mask == 0, read_failed=bool(status),
                    independent_trip_verified=False)

    @classmethod
    def replay_smb139x_reply(cls, *, allocated, dispatched, sent, previous, written, status):
        """b17+ba388, operation 1 after a successful address match. The
        36-byte reply reloads the global pointer after writing through +28.
        """
        if (not all(cls._object_identity(x) for x in (allocated, dispatched, sent))
                or type(status) is not int or not -32768 <= status <= 32767
                or any(x is not None and (type(x) is not int or not 0 <= x < 2**32)
                       for x in (previous, written))):
            raise ValueError('invalid SMB reply')
        same = allocated == dispatched == sent
        raw = written if written is not None else previous
        return dict(opcode=73, length=36, owner_matches=same,
                    reply_word=(raw*1000) & 0xffffffff if raw is not None and same else None,
                    candidate=same and written is not None and status == 0,
                    prior_output=written is None, delivery_verified=False, release_allowed=False)

    @classmethod
    def replay_rx_reader(cls, *, caller, stack_word, provider, snapshots):
        """The two work items branch on the output slot. BPP and the
        second default-state call first test the sign of the return value.
        """
        if (type(caller) is not int or caller not in (0x83090, 0x8819c, 0x6ccc0, 0x6d5c8)
                or type(stack_word) is not int or not 0 <= stack_word < 2**32):
            raise ValueError('invalid mode reader')
        row = cls.replay_rx_refill(provider=provider, snapshots=snapshots)
        checked = caller in (0x6ccc0, 0x6d5c8)
        failed = row['output'] is None
        word = stack_word if failed else row['output']
        branch = None if checked or row['discarded'] else 2 <= word <= 4
        return dict(row, checks_status=checked, unchecked_range_branch=branch,
                    usable_output=None if failed or row['discarded'] else word, release_allowed=False)

    @classmethod
    def replay_tracker_publish(cls, *, tracker, published, consumed, queue_allocated, timed_out, pending):
        """The +144 producer lock spans the wait. The +96 lock protects
        the payload and +40 store, not the worker's initial wait test.
        """
        if (not cls._object_identity(tracker)
                or any(x is not None and not cls._object_identity(x) for x in (published, consumed))
                or type(queue_allocated) is not bool):
            raise ValueError('invalid tracker ownership')
        if published is None:
            if any(x is not None for x in (consumed, timed_out, pending)):
                raise ValueError('unpublished tracker')
            return dict(ready_written=False, release_allowed=False)
        if type(timed_out) is not bool or (type(pending) is not bool if timed_out else pending is not None):
            raise ValueError('invalid tracker wait')
        return dict(ready_written=True, same_owner=tracker == published == consumed,
                    queue_present=queue_allocated, timeout_ticks=750,
                    cancel_sync_called=timed_out and pending, drain_verified=False, release_allowed=False)

    @staticmethod
    def replay_l2_trap(*, operation, address, length):
        """Trace the b9 wrapper through trap 86. Model arithmetic only."""
        if (type(operation) is not int or operation not in (8, 9)
                or any(type(x) is not int or not 0 <= x < 2**32 for x in (address, length))):
            raise ValueError('invalid L2 request')
        row = dict(wrapper=0x873ec if operation == 8 else 0x87404, release_verified=False)
        if (address | length) & 31:
            return dict(row, wrapper_status=32, trap=None)
        end = address + length
        if not length or end >= 2**32:
            return dict(row, wrapper_status=None, trap=86, range_call=False)
        first, last = address >> 12, (end-1) >> 12
        return dict(row, wrapper_status=None, trap=86, range_call=True, pages=last-first+1,
                    lock=operation == 8, first_line=address & ~63, last_line=(end-1) & ~63,
                    lines=((end-1) >> 6)-(address >> 6)+1)

    @classmethod
    def replay_directory_mutex(cls, *, lock_result, unlock_result, **descriptors):
        """Both heap wrappers ignore the lock return before allocation.
        Preserve a failed trap-32 result even if the unlock returns zero.
        """
        row = cls.replay_heap_callbacks(**descriptors)
        if (row['shared_argument'] is None or type(lock_result) is not int or lock_result not in (0, 47)
                or type(unlock_result) is not int or not 0 <= unlock_result < 2**32):
            raise ValueError('invalid mutex path')
        return dict(row, allocation_called=True, lock_failed=lock_result == 47,
                    paired_candidate=row['same_descriptor'] and not lock_result and not unlock_result)

    @classmethod
    def replay_fw_busy_worker(cls, *, requested, busy, old_pending, linked):
        """Worker +16, +24 and +32->+8 are address checks. A pending
        work skips this lookup entirely. Generations are host observations.
        """
        def key(value):
            return type(value) is tuple and len(value) == 3 and all(cls._object_identity(x) for x in value)
        if (not key(requested) or type(old_pending) is not bool
                or (busy is not None and not key(busy))
                or (old_pending and (busy is not None or linked is not None))
                or (not old_pending and type(linked) is not bool)):
            raise ValueError('invalid worker observations')
        match = busy is not None and all(a[0] == b[0] for a, b in zip(requested, busy))
        return dict(helper_called=not old_pending, busy_address_match=match,
                    same_generation=match and requested == busy, list_warning=linked is True,
                    submitter_drops=(), worker_release_verified=False)

    @staticmethod
    def replay_smb139x_ready(*, port, address, accumulated, final):
        """At the constructor tail, +22 becomes one even if +1f5560
        failed. Slot +172 returns this byte without consulting status.
        """
        if (any(type(x) is not int or not 0 <= x <= 255 for x in (port, address))
                or any(type(x) is not int or not -32768 <= x <= 65535 for x in (accumulated, final))):
            raise ValueError('invalid SMB139x constructor tail')
        status = (accumulated | final) & 0xffff
        return dict(record=(True, port, address), status=status if status < 32768 else status-65536,
                    hardware_verified=False)

    @classmethod
    def replay_smb139x_request(cls, *, platform, config24, key, address, records, output_word,
                               selector, owner, reader, statuses):
        """b17+82ff0, operation 1. Records are the live +172 predicate,
        +4 and +5 observations, not guesses from the constructor. output_word
        is observed after dispatch and may still contain the prior value.
        """
        if (type(records) is not tuple or len(records) != 2
                or any(type(r) is not tuple or len(r) != 3 or type(r[0]) is not bool
                       or any(type(x) is not int or not 0 <= x <= 255 for x in r[1:]) for r in records)
                or type(key) is not int or not 0 <= key < 2**32
                or type(address) is not int or not 0 <= address < 2**32
                or type(platform) is not int or platform not in (11, 31)
                or type(config24) is not int or not 0 <= config24 <= 255):
            raise ValueError('invalid operation 1 request')
        # b17+8377c uses configuration byte +24 only on platforms 11 and 31.
        layout = 'pair_ab' if config24 == 1 else 'pair_01'
        index = next((i for i, (live, port, device) in enumerate(records)
                      if live and (port | 256, device) == (key, address)), None)
        if index is None:
            if output_word is not None or statuses != () or reader is not None:
                raise ValueError('unmatched request has no dispatch')
            return dict(index=None, status=513, scaled_word=None, independent_trip_verified=False,
                        release_allowed=False)
        row = cls.replay_smb139x_binding(layout=layout, index=index, selector=selector,
                                         owner=owner, reader=reader, statuses=statuses)
        if (not row['owner_matches'] or row['method'] != 0x1f26b0
                or type(output_word) is not int or not 0 <= output_word < 2**32):
            raise ValueError('unresolved operation 1 output')
        # +831c8 scales even after an error. Outer setup and restore statuses
        # are separate from slot 152, so this is not the aggregate status.
        return dict(row, index=index, scaled_word=(output_word * 1000) & 0xffffffff,
                    output_verified=False)

    @classmethod
    def replay_smb139x_binding(cls, *, layout, index, selector, owner, reader, statuses):
        """Initial field values only, with no intervening writes. The same
        slot number denotes different functions in the two object families.
        """
        if (layout not in ('device7', 'pair_ab', 'pair_01')
                or type(index) is not int or index not in (0, 1)
                or type(selector) is not int or not 0 <= selector <= 255
                or not all(cls._object_identity(item) for item in (owner, reader))
                or type(statuses) is not tuple):
            raise ValueError('invalid SMB139x binding')
        singleton = layout == 'device7'
        if singleton and index:
            raise ValueError('unexpected singleton index')
        expected = (owner[0] + index * 360, owner[1])
        if not cls._object_identity(expected):
            raise ValueError('invalid device address')
        method = 0x1f75f0 if singleton else cls.replay_qrd_cached_query(
            152, selector=selector, cached=0)['method']
        row = dict(method=method, owner_matches=reader == expected, channel=None, status=None,
                   sampled=False, independent_trip_verified=False, shunt_verified=False, release_allowed=False)
        if reader != expected or method != 0x1f26b0:
            if statuses:
                raise ValueError('no matching ISNS call')
            return row
        # 848a4 and 84d84 both clear 1080 bytes. Only the first pair
        # supplies A/B. Its initial roles fail the getter's role check.
        role = index + (4 if layout == 'pair_ab' else 0)
        suffix = 65 + index if layout == 'pair_ab' else 0
        sample = cls.replay_smb139x_isns(selector=selector, roles=(role,) if not role else (role, role),
                                         suffix=None if role > 1 else suffix, statuses=statuses)
        return dict(row, **sample, initial_role=role, initial_suffix=suffix)

    @staticmethod
    def replay_device7_role(*, selector, request, write_status):
        """Nonzero gate at 1fd708/1f63b8. The role store is unconditional
        after the call for these two requests, including a failed write.
        """
        if (type(selector) is not int or not 0 <= selector <= 255
                or type(request) is not int or request not in (0, -1)
                or type(write_status) is not int or not -32768 <= write_status <= 32767):
            raise ValueError('invalid role update')
        return dict(writer=0x1fd6c0 if selector in (76, 89) else 0x1f6370,
                    register=0x2954, cached_role=request+1, status=write_status,
                    channel=None, hardware_verified=False)

    @classmethod
    def replay_rx_refill(cls, *, provider, snapshots):
        """Post-clear reads in completion order. Each snapshot supplies the
        child generation, cache epoch at read and publication, and bus reads.
        A changed epoch discards both fields, including a partial EPP fill.
        """
        if not cls._object_identity(provider) or type(snapshots) is not tuple or not snapshots:
            raise ValueError('missing post-disconnect samples')
        mode = power = discarded = 0
        epoch = None
        output = None
        for item in snapshots:
            if type(item) is not tuple or len(item) != 4:
                raise ValueError('invalid RX snapshot')
            child, start, end, reads = item
            if (not cls._object_identity(child) or any(type(x) is not int or not 0 <= x < 2**32
                                                       for x in (start, end))
                    or end < start or (epoch is not None and start < epoch)):
                raise ValueError('invalid RX epoch')
            if epoch != start:
                mode = power = 0
            epoch = end
            if child != provider or start != end:
                discarded += 1
                mode = power = 0
                output = None
                continue
            row = cls.replay_p9415_mode(cached_mode=mode, cached_power=power, reads=reads)
            mode, power, output = row['mode'], row['power'], row['output']
        return dict(mode=mode, power=power, output=output, discarded=discarded,
                    hardware_verified=False, work_drained=False)

    @staticmethod
    def replay_tracker_start(*, failure, subscription, stopped, ready, rechecked, phase):
        """First pass of the worker. Wakeup alone skips the queue site.
        Model ERR_PTR values using the unsigned 64-bit monitor field.
        """
        if (failure not in (None, 'subscribe', 'notify')
                or type(subscription) is not int or not 0 <= subscription < 2**64
                or any(type(x) is not bool for x in (stopped, ready, rechecked))
                or phase not in ('wake', 'handle', 'queue', 'work')
                or (failure and phase in ('queue', 'work'))
                or (stopped and (ready or rechecked)) or (not ready and rechecked)):
            raise ValueError('invalid tracker startup')
        return dict(unsubscribe=failure == 'notify' and 0 < subscription < 2**64-4095,
                    waiting=not stopped and not ready, rollback=failure is not None,
                    early_processing=ready and rechecked and phase != 'work',
                    exit_observed=False, release_allowed=False)

    @classmethod
    def replay_marker_input(cls, *, htid, size, cursor, tags, before, after, token):
        """Compare an externally observed token with the raw table-derived
        marker for the four initialized lanes. Never fabricate a conversion.
        """
        if type(htid) is not int or not 0 <= htid < 4:
            raise ValueError('uninitialized trace lane')
        marker = cls._trace_marker(0xfe007380, htid)
        row = cls.replay_ring_reader(token=token, htid=htid, size=size, cursor=cursor,
                                     tags=tags, before=before, after=after)
        return dict(row, marker=marker, raw_matches=marker == token, conversion_verified=False)

    @classmethod
    def replay_heap_callbacks(cls, *, locked, allocated, unlocked, callbacks):
        """Compare all three descriptor loads even if the outer pair matches."""
        if (not all(cls._object_identity(x) for x in (locked, allocated, unlocked))
                or type(callbacks) is not tuple or len(callbacks) != 2
                or any(type(x) is not int or not 0 <= x < 2**32 for x in callbacks)):
            raise ValueError('invalid directory callbacks')
        return dict(same_descriptor=locked == allocated == unlocked,
                    shared_argument=0xf03d6270 if callbacks == (0xf0112178, 0xf011218c) else None,
                    exclusion_verified=False)

    @classmethod
    def replay_l2_release(cls, *, unlock_first, unlock_last, **progress):
        """Compare an independently supplied operation-zero range with the
        completed lock prefix. Never assume a matching unlock was issued.
        """
        row = cls.replay_tlb_range(**progress)
        if (unlock_first, unlock_last) == (None, None):
            return dict(row, range_matches=False, release_verified=False)
        if (any(type(x) is not int for x in (unlock_first, unlock_last))
                or not 0 <= unlock_first <= unlock_last < 1 << 20
                or unlock_last-unlock_first == 0xfffff):
            raise ValueError('invalid unlock interval')
        return dict(row, range_matches=row['sync_reached'] and unlock_first == progress['first']
                    and unlock_last == progress['last'], release_verified=False)

    @classmethod
    def replay_fw_pending(cls, *, descriptor, previous, completed, cleanup):
        """A false queue return can mean already pending. Only account
        for drops belonging to this descriptor generation and callback.
        """
        if (not cls._object_identity(descriptor) or type(cleanup) is not tuple
                or any(x is not None and not cls._object_identity(x) for x in (previous, completed))):
            raise ValueError('invalid firmware ownership')
        drops = ('device', 'module', 'name', 'work')
        if cleanup != drops[:len(cleanup)] or (cleanup and completed is None):
            raise ValueError('invalid firmware drops')
        matched = completed == descriptor and previous in (None, descriptor)
        return dict(status=0, pending_was_set=previous is not None, helper_called=previous is None,
                    submitter_drops=(), outstanding=drops[len(cleanup):] if matched else drops,
                    firmware_release_verified=False)

    @classmethod
    def replay_tracker_teardown(cls, *, tracker, monitor_slot, buffer, worker_buffer, worker_exit,
                                route, events):
        """Compare the monitor's +216 owner and +2120 buffer at teardown.
        A wake or a published task pointer is not a thread exit observation.
        """
        if (route not in ('remove', 'registration_error', 'create_error')
                or not all(cls._object_identity(x) for x in (tracker, monitor_slot, buffer))
                or any(x is not None and not cls._object_identity(x) for x in (worker_buffer, worker_exit))
                or (route == 'create_error' and (events or worker_buffer is not None or worker_exit is not None))):
            raise ValueError('invalid tracker teardown')
        row = cls.replay_producer_drain(tracker, path='tracker', events=events)
        created = route != 'create_error'
        exited = not created or (worker_exit == tracker and row['stopped'])
        ownership = tracker == monitor_slot and worker_buffer in (None, buffer)
        return dict(row, thread_started=created, exit_matches=exited, ownership_matches=ownership,
                    buffer_bytes=2048, free_pc=0x1994d8 if route == 'remove' else 0x196850,
                    retirement_matches=ownership and exited and (not created or row['drain_matches']))

    @staticmethod
    def _trace_marker(marker_base, htid):
        return (marker_base + (htid << 3) + (htid << 29)) & 0xffffffff

    @classmethod
    def replay_trace_traps(cls, *, vector, marker_base, saved_pc, **scan):
        """Keep the address-derived marker and the supplied reader token separate.
        Only vectors 0 and 1 have both direct entries. ELR is loaded from +64.
        """
        if (type(vector) is not int or vector not in (0, 1, 2)
                or any(type(x) is not int or not 0 < x < 2**32 or x % 4 for x in (saved_pc, marker_base))):
            raise ValueError('invalid trace dispatch')
        if vector == 2:
            if scan:
                raise ValueError('no direct trace reader')
            return dict(direct=False, execution_verified=False)
        row = cls.replay_ring_reader(**scan)
        htid = scan['htid']
        marker = cls._trace_marker(marker_base, htid)
        return dict(row, direct=True, marker=marker, marker_matches=marker == scan['token'],
                    return_pc=saved_pc-row['rewind'], resumed=False)

    @classmethod
    def replay_directory_heap(cls, *, config24, config25, config26, config27, config30, bound,
                              allocation, before, after):
        """First directory allocation, assuming stable configuration reads.
        Heap callbacks at +36/+40 can see different descriptor generations.
        """
        if (any(type(x) is not int or not 0 <= x < 2**32 for x in
                (config24, config25, config26, config27, config30, bound, allocation))
                or not all(cls._object_identity(x) for x in (before, after))):
            raise ValueError('invalid heap observation')
        split = config30 != 0
        alternate = split and config27 != 0
        start, size = (config25, config27) if alternate else (config24, config26)
        request = 16*(bound + (2 if split else 1))+7
        if request >= 2**32 or allocation + request > 2**32:
            raise ValueError('directory allocation overflow')
        inside = (start > 0 and start+size <= 2**32 and start <= allocation
                  and allocation+request <= start+size)
        return dict(heap_slot=0xf03d6254 if alternate else 0xf03d6258, request=request,
                    fallback=split and not alternate, init_candidate=start > 0 and size > 30,
                    same_heap=before == after, inside=inside, allocation_failed=not allocation,
                    allocation_verified=False)

    @classmethod
    def replay_rx_disconnect(cls, *, table, child, reloaded_table, reloaded_child, phase, **sample):
        """Host sample taken during IRQ 19, after the +68 clear or during IRQ 7.
        VIRQ dispatch can queue work, so the sample phase must be explicit.
        """
        if (phase not in ('irq19', 'cleared', 'irq7')
                or not all(cls._object_identity(x) for x in (table, child, reloaded_table, reloaded_child))):
            raise ValueError('invalid RX handoff')
        same = table == reloaded_table and child == reloaded_child
        if not same:
            return dict(provider_matches=False, output=None, hardware_verified=False)
        if sample.keys() != {'cached_mode', 'cached_power', 'reads'}:
            raise ValueError('missing RX sample')
        if phase != 'irq19' and (sample['cached_mode'] or sample['cached_power']):
            raise ValueError('unexpected cache after disconnect without refill')
        row = cls.replay_p9415_mode(**sample)
        return dict(row, provider_matches=True, cleared=phase != 'irq19', work_drained=False)

    @classmethod
    def replay_tlb_range(cls, *, first, last, locked_lines, **entry):
        """b4+5bfc passes inclusive 4 KiB pages and operation 1.
        Count acquired 64-byte lines without executing or spinning on l2locka.
        """
        if (any(type(x) is not int for x in (first, last, locked_lines))
                or not 0 <= first <= last < 1 << 20 or (first == 0 and last == 0xfffff)):
            raise ValueError('unrepresentable page range')
        lines = (last-first+1)*64
        if not 0 <= locked_lines <= lines:
            raise ValueError('invalid line count')
        completed = locked_lines == lines
        if not completed and entry.get('restored_ssr') is not None:
            raise ValueError('restoration before range completion')
        row = cls.replay_tlb_entry(**entry)
        if not row['range_call']:
            raise ValueError('TLB entry skips range')
        return dict(row, lines=lines, sync_reached=completed, restore_reached=completed and row['switched'],
                    restore_unconfirmed=row['switched'] and not row['restored'],
                    retry_address=None if completed else (first << 12) + locked_lines*64)

    @classmethod
    def replay_fw_registration(cls, *, stage, uevent, queued, callback, invoked, returned, cleanup):
        """Observed registration path and the normal worker's reference drops.
        The firmware object is owned separately from the work descriptor.
        """
        failures = {'allocate': -12, 'name': -12, 'module': -14}
        if (stage not in (*failures, 'enqueue') or type(uevent) is not bool
                or not cls._object_identity(callback) or type(returned) is not bool
                or (invoked is not None and not cls._object_identity(invoked))
                or type(cleanup) is not tuple
                or (type(queued) is not bool if stage == 'enqueue' else queued is not None)
                or (invoked is not None and queued is not True) or (returned and invoked is None)):
            raise ValueError('invalid firmware registration')
        expected = {'allocate': (), 'name': ('work',), 'module': ('name', 'work'),
                    'enqueue': ('device', 'module', 'name', 'work') if returned else ()}[stage]
        if cleanup != expected[:len(cleanup)]:
            raise ValueError('invalid firmware release order')
        return dict(status=failures.get(stage, 0), flags=3 if uevent else 6,
                    callback_matches=invoked == callback, worker_released=returned and cleanup == expected,
                    rollback_complete=stage in failures and cleanup == expected, firmware_release_verified=False)

    @classmethod
    def replay_smb139x_isns(cls, *, selector, roles, suffix, statuses):
        """Replay slot 152 with valid arguments. Role zero jumps past the second
        comparison at b17+1f2788. The five calls include setup and restoration.
        """
        query = cls.replay_qrd_cached_query(152, selector=selector, cached=0)
        if (query['method'] != 0x1f26b0 or type(roles) is not tuple or not roles
                or any(type(x) is not int or not -128 <= x <= 127 for x in roles)
                or len(roles) != (1 if roles[0] == 0 else 2)):
            raise ValueError('invalid SMB139x role reads')
        sampled = roles[0] == 0 or roles[1] == 1
        if (type(statuses) is not tuple or len(statuses) != (5 if sampled else 0)
                or any(type(x) is not int or not -2**31 <= x < 2**32 for x in statuses)
                or ((type(suffix) is not int or not 0 <= suffix <= 255) if sampled else suffix is not None)):
            raise ValueError('invalid SMB139x call sequence')
        status = 0 if sampled else 513
        for value in statuses:
            status |= value & 0xffff
        return dict(status=status if status < 32768 else status-65536, sampled=sampled,
                    channel={65: 55, 66: 56}.get(suffix), log_unit='mA', fresh_candidate=False,
                    independent_trip_verified=False, shunt_verified=False, release_allowed=False)

    @classmethod
    def replay_sc8547d_irq(cls, *, source, local_phy, chip_free, probe_read, registered,
                           checked, dispatched, **sample):
        """Candidate local VOOC path only. Board selection remains independent."""
        if (source not in ('interrupt', 'disable') or type(local_phy) is not bool
                or (type(chip_free) is not bool if local_phy else chip_free is not None)
                or (probe_read is not None and (type(probe_read) is not int or not -2**31 <= probe_read <= 255))
                or (probe_read is not None) != bool(local_phy and chip_free)):
            raise ValueError('invalid SC8547D probe')
        attempt = probe_read is not None and probe_read >= 0
        if (type(registered) is not bool if attempt else registered is not None):
            raise ValueError('unexpected VOOC registration')
        row = dict(registration_attempted=attempt, provider_matches=False,
                   independent_trip_verified=False, release_allowed=False)
        if not registered:
            if checked is not None or dispatched is not None or sample:
                raise ValueError('no local interrupt provider')
            return row
        if not all(cls._object_identity(x) for x in (checked, dispatched)):
            raise ValueError('missing callback table identity')
        if checked != dispatched:
            if sample:
                raise ValueError('sample from replaced provider')
            return row
        result = cls.replay_cp_status(**sample)
        return dict(result, registration_attempted=True, provider_matches=True,
                    publish_pc=0x1f1c5c if source == 'interrupt' else 0x1f1f88)

    @staticmethod
    def replay_error36(*, topic, subscriber, read_status=None, payload=None, allocated=False,
                       copied=False, wait=None, pending=False):
        """Gauge callback, item 36. Missing topic skips allocation.
        For the branch reading this publication, a valid synchronous publish
        returns zero even when the subscriber fails to build its upload.
        """
        if (any(type(v) is not bool for v in (topic, subscriber, allocated, copied, pending))
                or (subscriber and not topic) or subscriber != (read_status is not None)
                or (subscriber and (type(read_status) is not int or not -2**31 <= read_status <= 0))
                or (read_status == 0 and (type(payload) is not bytes or len(payload) > 1023))
                or (read_status != 0 and (payload is not None or allocated))
                or (copied and not allocated)
                or (wait is not None and (not copied or type(wait) is not int or not 0 <= wait <= 750))
                or (pending and wait != 0)):
            raise ValueError('invalid error topic delivery')
        # No need to retain the private string in the result.
        size = len(payload.split(b'\0', 1)[0]) if allocated else None
        if wait is not None and not size:
            raise ValueError('empty report cannot reach upload wait')
        return dict(publish_status=0 if topic else None, free_site=0x147294 if topic else None,
                    payload_bytes=size, temporary_freed=allocated, copy_created=copied,
                    timeout=wait == 0, cancel_requested=pending, upload_verified=False)

    @classmethod
    def _valid_pc_sample(cls, sample):
        """Optional (dispatch ID, thread identity, aligned instruction address)."""
        return sample is None or (type(sample) is tuple and len(sample) == 3
                                  and cls._object_identity(sample[1])
                                  and all(type(v) is int and 0 < v < 2**32 for v in sample[::2])
                                  and sample[2] % 4 == 0)

    @classmethod
    def replay_after_rte(cls, *, first_step, **dispatch):
        """Correlate a separately observed retired instruction with the
        exception return. Neither an ELR restore nor a fetch implies retirement.
        """
        row = cls.replay_waiter_rte(**dispatch)
        if not cls._valid_pc_sample(first_step):
            raise ValueError('invalid retirement sample')
        return dict(row, retired_matches=row['waiter_pc_matches'] and first_step == dispatch['resumed'])

    @classmethod
    def replay_close_return(cls, *, backing, route, status, record, allocator_returned):
        """The b9+81938 call uses the object's +16 handle. Its r0 is replaced
        immediately on return. A later allocator result cannot fill this gap.
        """
        if (not cls._object_identity(backing) or route not in ('local', 'trap', 'missing')
                or type(allocator_returned) is not bool
                or (status is not None and (type(status) is not int or not -2**31 <= status < 2**31))
                or (record is not None and not cls._object_identity(record))
                or (status is None) != (record is None) or (route == 'missing' and status not in (None, -1))):
            raise ValueError('invalid backing close return')
        matched = record == backing and status == 0
        return dict(close_matches=matched, chain_matches=matched and allocator_returned,
                    release_verified=False)

    @classmethod
    def replay_config_iteration(cls, limits, *, results, maximum):
        """b9+7a67c calls once per entered iteration. A -1 skips the store
        but still reaches the bound reload. Reject other negative indices.
        """
        row = cls.replay_config40_scan(limits)
        if (type(maximum) is not int or not 0 <= maximum < 2**31 or type(results) is not tuple
                or len(results) != row['iterations']
                or any(type(x) is not int or not -1 <= x < 2**31 for x in results)):
            raise ValueError('invalid configuration loop observations')
        return dict(row, store_candidates=tuple(x for x in results if 0 <= x <= maximum),
                    skipped=tuple(i for i, x in enumerate(results, 1) if x == -1 or x > maximum))

    @classmethod
    def replay_partial_drain(cls, *, created, expected, found, events):
        """Partial sysfs creation. Only a matching class lookup can initiate
        the device_del walk here. Model ordinary active references per file.
        """
        if (type(created) is not int or not 0 <= created < 11 or not cls._object_identity(expected)
                or (found is not None and not cls._object_identity(found))
                or type(events) is not tuple or len(events) > 256):
            raise ValueError('invalid partial IC registration')
        active, blocked, drained = set(), set(), set()
        for event in events:
            if (type(event) is not tuple or len(event) != 3 or type(event[1]) is not int
                    or not 0 <= event[1] < created):
                raise ValueError('invalid IC file event')
            op, file, reader = event
            key = (file, reader)
            if op in ('enter', 'leave'):
                if not cls._object_identity(reader):
                    raise ValueError('invalid active reference')
                if op == 'enter' and file not in blocked and key not in active:
                    active.add(key)
                elif op == 'leave' and key in active:
                    active.remove(key)
                else:
                    raise ValueError('invalid IC reference order')
            elif reader is None and found == expected:
                if op == 'deactivate' and file not in blocked:
                    blocked.add(file)
                elif (op == 'drained' and file in blocked and file not in drained
                      and not any(f == file for f, _ in active)):
                    drained.add(file)
                else:
                    raise ValueError('invalid IC drain order')
            else:
                raise ValueError('unmatched IC removal')
        return dict(active=len(active), waiting=tuple(sorted(blocked-drained)),
                    drain_matches=found == expected and len(drained) == created, release_allowed=False)

    @classmethod
    def replay_resume_context(cls, *, ssr, epoch, probes, **image):
        """Correlate normalized page samples with one context and probe epoch.
        No assumption that the selector calls the nearby b1+2acc helper.
        """
        row = cls.replay_resume_pages(**image)
        if (type(ssr) is not int or not 0 <= ssr < 2**32 or type(epoch) is not int
                or not 0 < epoch < 2**32 or type(probes) is not tuple or len(probes) > 256
                or any(type(p) is not tuple or len(p) != 3
                       or any(type(x) is not int or not 0 <= x < 2**32 for x in p) for p in probes)):
            raise ValueError('invalid translation probes')
        context = (ssr >> 8) & 127
        pages = {0xfe102, 0xfe124, 0xfe125, image['target'] >> 12}
        keys = {(context << 20) | page for page in pages}
        valid = (len(probes) == len(keys) and {key for _, key, _ in probes} == keys
                 and all(gen == epoch and raw < 256 for gen, _, raw in probes))
        return dict(row, context=context, context_matches=row['pages_match'] and valid,
                    translation_verified=False)

    @classmethod
    def replay_failure_store(cls, *, state, store_seen, state_after, completion, **foreground):
        """Only the full '-1' marker and states 0..3. A short prefix has
        independent parsing effects and provides no abort confirmation.
        """
        row = cls.replay_firmware_failure(**foreground)
        if (type(state) is not int or not 0 <= state <= 3 or type(store_seen) is not bool
                or type(completion) is not bool or (state_after is not None and
                    (type(state_after) is not int or not 0 <= state_after <= 3))
                or (not store_seen and (state_after is not None or completion))
                or (store_seen and foreground['opened'] != 2)):
            raise ValueError('invalid loading attribute trace')
        active = state in (0, 1)
        observed = row['failure_marker_complete'] and store_seen
        return dict(row, terminal_skip=observed and not active, abort_matches=observed and active
                    and state_after == 3 and completion, waiter_exit_verified=False)

    @classmethod
    def replay_mms_links(cls, events):
        """Track embedded nodes until unlink, including nested notifications.
        One record is (link/unlink, subscription identity, sync, delivery ID).
        """
        if type(events) is not tuple or not 0 < len(events) <= 256:
            raise ValueError('invalid subscription history')
        active, seen = {}, set()
        for event in events:
            if (type(event) is not tuple or len(event) != 4 or event[0] not in ('link', 'unlink')
                    or not cls._object_identity(event[1])
                    or type(event[2]) is not bool or type(event[3]) is not int or not 0 < event[3] < 2**32):
                raise ValueError('invalid subscription event')
            op, key, sync, delivery = event
            offset = 176 if sync else 160
            node = (key[0], offset)
            if op == 'link':
                if delivery in seen or node in active or any(
                        k[0] == key[0] and k != key for k, _ in active.values()):
                    return dict(conflict=offset, drained=False)
                active[node] = (key, delivery)
                seen.add(delivery)
            elif active.get(node) == (key, delivery):
                del active[node]
            else:
                raise ValueError('unmatched unlink')
        return dict(conflict=None, drained=not active)

    @classmethod
    def replay_post_jump(cls, *, trace, execution, dispatch_id, **dispatch):
        """A trace(+32) precedes jumpr. Require an independent first-PC record."""
        row = cls.replay_trap_dispatch(**dispatch)
        if (type(dispatch_id) is not int or not 0 < dispatch_id < 2**32
                or (trace is not None and (type(trace) is not int or not 0 <= trace < 2**32))
                or not cls._valid_pc_sample(execution)):
            raise ValueError('invalid post-jump sample')
        match = row['continuation_matches'] and execution == (dispatch_id, row['selected'], dispatch['saved_pc'])
        return dict(row, trace_present=trace is not None, execution_matches=match,
                    waiter_resumed=match and row['waiter_resumed'])

    @classmethod
    def replay_waiter_rte(cls, *, elr, resumed, **dispatch):
        """For b4+2a70 only, distinguish entering restore from returning to +64."""
        row = cls.replay_post_jump(**dispatch)
        if (dispatch['saved_pc'] != 0xfe002a70 or type(elr) is not int or not 0 < elr < 2**32
                or elr % 4 or not cls._valid_pc_sample(resumed)):
            raise ValueError('invalid exception return')
        return dict(row, waiter_pc_matches=row['waiter_resumed'] and
                    resumed == (dispatch['dispatch_id'], dispatch['waiter'], elr))

    @classmethod
    def replay_final_close(cls, *, observed, callback, handle, group_limit, slot_limit, **release):
        """Correlate the delegated method 81 slot with the destructor and backing close."""
        if release['site'] != 0xe108:
            raise ValueError('unexpected close dispatcher')
        row = cls.replay_method81_return(handle=handle, group_limit=group_limit, slot_limit=slot_limit,
                                         word=release['tag'], observed=observed, callback=callback)
        last = cls.replay_allocator_close(**release)
        return dict(row, chain_matches=row['return_matches'] and row['calls_release']
                    and row['release_returned'] and last['completed'])

    @classmethod
    def replay_config_consumers(cls, value119, value40, *, cached119, cached40, writes):
        """Writes since the initial two cache fills, excluding the fills themselves."""
        row = cls.replay_config_history(value119, value40, writes=writes)
        if any(type(v) is not int or not 0 <= v < 2**32 for v in (cached119, cached40)):
            raise ValueError('invalid configuration cache')
        return dict(row, slot_matches=row['unchanged119'] and cached119 == value119
                    and not cls._overlapping_writes(writes, (0xfe007000, 4)),
                    gate_matches=row['unchanged40'] and cached40 == value40
                    and not cls._overlapping_writes(writes, (0xf04a9124, 4)))

    @staticmethod
    def replay_config40_scan(samples):
        """Initial gate, then one unsigned limit reload after each iteration.
        A prefix that still permits the next iteration is incomplete.
        """
        if (type(samples) is not tuple or not 0 < len(samples) <= 256
                or any(type(x) is not int or not 0 <= x < 2**32 for x in samples)):
            raise ValueError('invalid configuration scan')
        more = samples[0] != 0
        for index, limit in enumerate(samples[1:], 1):
            if not more:
                raise ValueError('limit reload after exit')
            more = index+1 <= limit
        return dict(iterations=len(samples)-1, finished=not more,
                    stable=all(v == samples[0] for v in samples), runtime_verified=False)

    @classmethod
    def replay_rx_readers(cls, *, created, duplicate, events):
        """Host observations for file failure or duplicate rejection before IC publication."""
        if (type(created) is not int or not 0 <= created <= 11 or type(duplicate) is not bool
                or duplicate != (created == 11) or type(events) is not tuple or len(events) > 256):
            raise ValueError('invalid RX registration history')
        live, seen = set(), set()
        destroyed = False
        for event in events:
            if event == 'destroy':
                if destroyed:
                    raise ValueError('duplicate destroy')
                destroyed = True
                continue
            if (type(event) is not tuple or len(event) != 3 or event[0] not in ('enter', 'leave')
                    or type(event[1]) is not int or not 0 <= event[1] < created
                    or not cls._object_identity(event[2])):
                raise ValueError('invalid RX reader')
            key = event[1:]
            if event[0] == 'enter' and not destroyed and key not in seen:
                live.add(key)
                seen.add(key)
            elif event[0] == 'leave' and key in live:
                live.remove(key)
            else:
                raise ValueError('invalid RX reader order')
        row = cls.replay_rx_probe_failure('register', readers=len(live))
        return dict(row, explicit_removals=11 if duplicate else 0, quiet_at_free=destroyed and not live)

    @classmethod
    def replay_resume_pages(cls, mode, *, mappings, **image):
        """Injected (VA page, PA page, executable) samples for the unrelocated image."""
        row = cls.replay_resume_mapping(mode, **image)
        if (type(mappings) is not tuple or len(mappings) > 256
                or any(type(m) is not tuple or len(m) != 3 or type(m[2]) is not bool
                       or any(type(v) is not int or not 0 <= v < 2**32 or v % 4096 for v in m[:2])
                       for m in mappings)):
            raise ValueError('invalid resume page')
        target = image['target']
        segment = 1 if mode in (1, 2) else 3
        va, pa = (0xfe100000, 0x9df00000) if segment == 1 else (0xfe523000, 0x9e323000)
        required = ((0xfe102000, 0x9df02000, True), (0xfe124000, 0x9df24000, False),
                    (0xfe125000, 0x9df25000, False), (target & ~4095, pa+(target & ~4095)-va, True))
        def matches(page, physical, code):
            found = [(p, x) for v, p, x in mappings if v == page]
            return len(found) == 1 and found[0][0] == physical and (not code or found[0][1])
        return dict(row, segment=segment, pages_match=row['image_matches'] and all(matches(*m) for m in required))

    @classmethod
    def replay_firmware_failure(cls, fork, *, opened, written, closed):
        """Foreground error paths. Descriptors are identified by stack offsets."""
        if (fork not in ('failed', 'disabled') or type(opened) is not int or not 0 <= opened <= 2
                or type(closed) is not tuple or len(closed) > 2
                or any(type(fd) is not int or fd not in (112, 116) for fd in closed)
                or (opened == 2 and (type(written) is not int or not -1 <= written <= 2))
                or (opened < 2 and written is not None)):
            raise ValueError('invalid foreground failure')
        row = cls.replay_firmware_handler(fork, 0)
        return dict(row, failure_marker_complete=written == 2,
                    close_order_matches=closed == (116, 112)[:opened][::-1], retry_verified=False)

    @classmethod
    def replay_enqueue_exception(cls, attempts, **cleanup):
        """The frame metadata alone gives no evidence of queue cleanup."""
        state = cls.replay_new_failure(attempts)
        if attempts[-1] not in ('handler_threw', 'no_handler'):
            raise ValueError('no allocation exception')
        return {**state, **cls.replay_enqueue_abort(**cleanup)}

    @staticmethod
    def replay_mms_notifications(events):
        """One cache item, nested notifications. Publish denotes write unlock.
        Generation numbers are harness labels, absent from the copied word.
        """
        if type(events) is not tuple or not 0 < len(events) <= 256:
            raise ValueError('invalid MMS history')
        current = 0
        pending, stack, copies = set(), [], []
        locked = copied = False
        for event in events:
            if (type(event) is not tuple or len(event) != 2 or type(event[1]) is not int
                    or not 0 < event[1] < 2**32):
                raise ValueError('invalid notification event')
            op, gen = event
            if locked:
                if op == 'copy' and not copied and gen == current:
                    copies.append((stack[-1], gen))
                    copied = True
                elif op == 'unlock' and copied and gen == stack[-1]:
                    locked = copied = False
                else:
                    raise ValueError('invalid read critical section')
            elif op == 'publish' and gen > current:
                current = gen
                pending.add(gen)
            elif op == 'enter' and gen in pending:
                pending.remove(gen)
                stack.append(gen)
            elif op == 'lock' and stack and gen == stack[-1]:
                locked = True
            elif op == 'return' and stack and gen == stack[-1]:
                stack.pop()
            else:
                raise ValueError('invalid notification order')
        return dict(copies=tuple(copies), drained=not pending and not stack,
                    superseded=any(a != b for a, b in copies), freshness_verified=False)

    @classmethod
    def replay_trap_dispatch(cls, caller, waiter, priorities, *, saved_pc, running, pc):
        """b4+24fc with a selected waiter. Check the first continuation only."""
        if (not cls._object_identity(caller) or not cls._object_identity(waiter)
                or caller[0] == waiter[0] or type(priorities) is not tuple or len(priorities) != 2
                or any(type(x) is not int or not 0 <= x < 2**32 for x in priorities)
                or (running is None) != (pc is None)
                or (running is not None and not cls._object_identity(running))
                or any(type(x) is not int or not 0 < x < 2**32 or x % 4
                       for x in ((saved_pc,) if pc is None else (saved_pc, pc)))):
            raise ValueError('invalid scheduler observation')
        selected, queued = (caller, waiter) if priorities[1] > priorities[0] else (waiter, caller)
        match = running == selected and pc == saved_pc
        return dict(selected=selected, queued=queued, continuation_matches=match,
                    waiter_resumed=match and selected == waiter, wake_verified=False)

    @classmethod
    def replay_method81_return(cls, *, observed, callback, **slot):
        """Delegated close. A last put discards the +8 callback result."""
        row = cls.replay_dal_close81(**slot)
        if (any(v is not None and (type(v) is not int or not -2**31 <= v < 2**31)
                for v in (observed, callback)) or (callback is not None and not row['calls_release'])):
            raise ValueError('invalid close observation')
        return dict(row, return_matches=observed == row['status'],
                    release_returned=callback is not None, callback_status=callback)

    @classmethod
    def replay_config_history(cls, value119, value40, *, writes):
        """Static roots only. Include directory replacements and partial stores."""
        if any(type(v) is not int or not 0 <= v < 2**32 for v in (value119, value40)):
            raise ValueError('invalid configuration sample')
        a = cls._overlapping_writes(writes, (0xfe124638, 4), (0xfe1261b8, 4), (0xfe1248dc, 4))
        b = cls._overlapping_writes(writes, (0xf03d61c8, 4), (0xf01035f8, 4), (0xf01010a0, 4))
        return dict(unchanged119=value119 == 8 and not a, unchanged40=value40 == 8 and not b,
                    runtime_verified=False)

    @staticmethod
    def replay_rx_probe_failure(stage, *, readers=0, gap_lookup=False, error=None):
        """Device +168 remains published between devm_kfree and the null store."""
        published = stage != 'allocate'
        prop = stage in ('type', 'index')
        if (stage not in ('allocate', 'type', 'index', 'register')
                or type(readers) is not int or not 0 <= readers < 2**32 or type(gap_lookup) is not bool
                or (not published and (readers or gap_lookup))
                or (prop and (type(error) is not int or not -2**31 <= error < 0))
                or (not prop and error is not None)):
            raise ValueError('invalid virtual RX failure')
        return dict(status=error if prop else (-19 if published else -12),
                    trace=('publish', 'free', 'clear') if published else (),
                    exposed=bool(readers or gap_lookup), drain_verified=False)

    @staticmethod
    def replay_resume_mapping(mode, *, selector_pa, flag_pa, table_pa, target):
        """Image addresses from b0 program headers, before any runtime remap."""
        targets = (0xfe527e00, 0xfe1029c0, 0xfe102720, 0xfe5252d0, 0xfe5280dc, 0xfe5234f4)
        if (type(mode) is not int or not 0 <= mode < len(targets)
                or any(type(v) is not int or not 0 <= v < 2**32 or v % 4
                       for v in (selector_pa, flag_pa, table_pa, target))):
            raise ValueError('invalid resume mapping')
        return dict(image_matches=(selector_pa, flag_pa, table_pa, target) ==
                    (0x9df02a84, 0x9df25144, 0x9df24168, targets[mode]), caller_verified=False)

    @classmethod
    def replay_firmware_handler(cls, fork, returned_word):
        """Firmware add event. The parent continuation cannot acknowledge child work."""
        if fork not in ('disabled', 'failed', 'parent'):
            raise ValueError('invalid firmware branch')
        row = cls.replay_direct_listener((0x13b6a0,), ((0x13b6a0, returned_word),))
        return dict(row, foreground=fork != 'parent', fallback=fork == 'failed')

    @staticmethod
    def replay_new_failure(attempts):
        """One non-aligned operator new invocation. Each retry needs a returning handler."""
        if (type(attempts) is not tuple or not 0 < len(attempts) <= 256
                or any(v != 'retry' for v in attempts[:-1])
                or attempts[-1] not in ('allocated', 'no_handler', 'handler_threw', 'retry')):
            raise ValueError('invalid allocator trace')
        return dict(malloc_calls=len(attempts), throw_bad_alloc=attempts[-1] == 'no_handler',
                    allocated=attempts[-1] == 'allocated', rollback_verified=False)

    @classmethod
    def replay_async_refresh(cls, *, adjacent, repaired, callback_status, written_word,
                             cache_word, **read):
        """Each pair is ordered (previous, next). Observe both neighbour
        links after deletion, including a singleton with one sentinel.
        """
        if (any(type(pair) is not tuple or len(pair) != 2
                or not all(cls._object_identity(k) for k in pair) for pair in (adjacent, repaired))
                or type(callback_status) is not int or not -2**31 <= callback_status < 2**31
                or type(cache_word) is not int or not 0 <= cache_word < 2**64
                or (written_word is not None and (type(written_word) is not int
                                                  or not 0 <= written_word < 2**64))):
            raise ValueError('invalid refresh evidence')
        # At +146c34 the update scratch starts at zero. A successful
        # getter can therefore return zero even after a failed updater.
        published = 0 if written_word is None else written_word
        refreshed = (callback_status == 0 and written_word is not None
                     and published == cache_word == read['output'])
        fixed = (repaired == adjacent[::-1] and all(k[0] != read['node'] for k in adjacent)
                 and (adjacent[0][0] != adjacent[1][0] or adjacent[0] == adjacent[1]))
        row = cls.replay_async_read(neighbours_fixed=fixed, refreshed=refreshed, **read)
        return dict(row, published_word=published, neighbours_match=fixed,
                    accepted_word=row['accepted_word'] if row['reusable'] else None)

    @classmethod
    def replay_trap67(cls, *, selected, scheduled, method3_handle, **unlock):
        """Trap 67 can return zero without handing the lock to a waiter.
        Model only method 3 calls routed through the local process table.
        """
        if (any(k is not None and not cls._object_identity(k) for k in (selected, scheduled))
                or not cls._object_identity(method3_handle) or unlock['destructor'] != 0x81930):
            raise ValueError('invalid trap handoff')
        row = cls.replay_heap_unlock(**unlock)
        if row['unlock_path'] != 'trap67':
            raise ValueError('missing trap 67 path')
        handed = selected is not None and selected == scheduled and selected[0] != unlock['caller'][0]
        # b9+7d460 rejects a close of handle 4 itself.
        routed = method3_handle == unlock['backing'] and method3_handle[0] != 4
        return dict(row, handoff_matches=handed, close_routed=routed,
                    completed=row['completed'] and handed and routed, wake_verified=False)

    @staticmethod
    def replay_process_ids(slot, previous, *, observed, config40, last_slot=8):
        """+4 begins at slot+1. Recycling adds 128 modulo 2**31.
        Reobserving an ID after wrap cannot establish object identity.
        """
        if (type(last_slot) is not int or not 0 <= last_slot < 128
                or type(slot) is not int or not 0 <= slot <= last_slot
                or (previous is not None and (type(previous) is not int or not 0 <= previous < 2**31
                                             or (previous - slot - 1) % 128))
                or type(observed) is not int or not 0 <= observed < 2**31
                or type(config40) is not int or not 0 <= config40 < 2**32):
            raise ValueError('invalid process slot')
        expected = slot+1 if previous is None else (previous+128) & 0x7fffffff
        wrapped = previous is not None and expected < previous
        return dict(expected=expected, wrapped=wrapped, id_matches=expected == observed,
                    gate_nonzero=config40 != 0, matches_image=config40 == 8 and last_slot == 8,
                    identity_verified=False)

    @classmethod
    def replay_rx_remove_window(cls, *, published, before_exit, after_exit, unregistered,
                                online, drained, cleared):
        """The offline branch skips exit and reuses its first parent load."""
        if (not all(cls._object_identity(k) for k in (published, before_exit, unregistered))
                or type(online) is not int or not 0 <= online <= 255
                or any(type(v) is not bool for v in (drained, cleared))
                or (not cls._object_identity(after_exit) if online == 1 else after_exit is not None)):
            raise ValueError('invalid parent reload')
        target = after_exit if online == 1 else before_exit
        same = published == before_exit == target == unregistered
        return dict(target=target, parent_matches=same, retired=same and drained and cleared,
                    teardown_verified=False)

    @staticmethod
    def replay_resume_bases(page_pc, exact_pc, *, selector_target):
        """Relate b1+168 page arithmetic to the b1+d7c exact PC sample."""
        if any(type(n) is not int or not 0 <= n < 2**32 or n % 4
               for n in (page_pc, exact_pc, selector_target)):
            raise ValueError('invalid relocation PC')
        page = ((page_pc & ~4095) - 0xfe100000) & 0xffffffff
        exact = (exact_pc - 0xfe100d7c) & 0xffffffff
        same = (page_pc & 4095) == 0x168 and page == exact
        return dict(page_delta=page, s54=exact, flag_address=(0xfe125144+exact) & 0xffffffff,
                    selector_matches=same and selector_target == ((0xfe102a84+exact) & 0xffffffff),
                    caller_verified=False)

    @staticmethod
    def replay_direct_listener(handlers, returns):
        """A normal return from each vtable +16 call leads to w0=1.
        Treat returned words as opaque, including when handlers return void.
        """
        if (type(handlers) is not tuple or type(returns) is not tuple
                or not len(returns) <= len(handlers) <= 256
                or any(type(x) is not int or not 0 < x < 2**64 for x in handlers)
                or any(type(v) is not tuple or len(v) != 2 or type(v[0]) is not int
                       or type(v[1]) is not int or not 0 <= v[1] < 2**32 for v in returns)):
            raise ValueError('invalid direct listener trace')
        complete = tuple(v[0] for v in returns) == handlers
        return dict(continue_poll=complete, result=1 if complete else None, delivery_verified=False)

    @staticmethod
    def replay_enqueue_abort(sequence, *, site, entries, removed, unlocked):
        """Injected unwind of one enqueue, independent of the listener's return.
        Each cleanup identifies (resource, sequence, generation).
        """
        if (type(sequence) is not int or not 0 < sequence < 2**63
                or type(site) is not int or site not in (0x137ad8, 0x138a54)
                or type(unlocked) is not bool
                or any(type(rows) is not tuple or len(rows) > 2 for rows in (entries, removed))
                or any(type(r) is not tuple or len(r) != 3 or r[0] not in ('fifo', 'dependency', 'index')
                       or any(type(v) is not int or not 0 < v < 2**63 for v in r[1:])
                       for r in entries + removed)):
            raise ValueError('invalid enqueue abort')
        # Both allocation sites precede insertion of a new index node.
        valid = (not entries if site == 0x137ad8 else
                 len(entries) == 1 and entries[0][0] in ('fifo', 'dependency') and entries[0][1] == sequence)
        return dict(rollback_matches=valid and entries == removed and unlocked,
                    resync=True, rollback_verified=False)

    @classmethod
    def replay_async_read(cls, *, delete_valid, neighbours_fixed, self_linked,
                          output, refreshed, **delivery):
        """The callback reads a pre-zeroed stack slot even on early failure.
        Self-linking happens independently of neighbour repair.
        """
        if (any(type(v) is not bool for v in (delete_valid, neighbours_fixed, self_linked, refreshed))
                or (output is not None and (type(output) is not int or not 0 <= output < 2**64))):
            raise ValueError('invalid asynchronous read')
        row = cls.replay_dual_delivery(**delivery)
        consumed = 0 if output is None else output & 0xffffffff
        reusable = (row['protected'] and delivery['node'] == delivery['subscriber'][0]+160
                    and delete_valid and neighbours_fixed and self_linked)
        accepted = row['delivery_matches'] and output is not None and refreshed
        return dict(row, stack_word=consumed, reusable=reusable,
                    accepted_word=consumed if accepted else None)

    @classmethod
    def replay_rx_forward(cls, *, irq, parent, current_parent, **capture):
        """The registered argument is the private object. Its +8 points
        to the parent IC, while the triggering child comes from its +24 table.
        """
        handlers = {0: 0x132e9c, 19: 0x132ee0, 15: 0x132f08, 7: 0x132f30, 20: 0x132f58}
        if (type(irq) is not int or irq not in handlers
                or not all(cls._object_identity(x) for x in (parent, current_parent))):
            raise ValueError('invalid RX parent')
        row = cls.replay_rx_capture(**capture)
        stable = (row['capture_matches'] and parent == current_parent
                  and parent[0] not in (capture['argument'][0], capture['child'][0])
                  and capture['function'] == handlers[irq])
        return dict(row, forward_candidate=(parent, irq) if stable else None,
                    parent_lifetime_verified=False)

    @classmethod
    def replay_heap_unlock(cls, *, caller, owner, depth, waiters, outcome, **close):
        """Observe the inner unlock before the wrapper overwrites r0.
        Trap return and a changed lock owner need independent observations.
        """
        if (not cls._object_identity(caller) or not cls._object_identity(owner)
                or any(type(n) is not int or not 0 <= n < 2**32 for n in (depth, waiters))
                or (outcome is not None and (type(outcome) is not int or not -2**31 <= outcome < 2**31))):
            raise ValueError('invalid heap unlock')
        row = cls.replay_allocator_close(**close)
        if caller != owner:
            path = 'owner_mismatch'
        elif depth:
            path = 'recursive'
        elif waiters:
            path = 'trap67'
        else:
            path = 'atomic'
        return dict(row, unlock_path=path, wrapper_result=0 if outcome is not None else None,
                    completed=row['completed'] and path != 'owner_mismatch' and outcome == 0)

    @classmethod
    def replay_registered_process(cls, identifier, chain, *, record, reloaded, result4,
                                  gate, registration, **route):
        """Match operation 1's result field and the handle 4 table at dispatch.
        A nonzero gate alone does not show that registration survived a reset.
        """
        if (not all(cls._object_identity(v) for v in (record, reloaded))
                or any(type(n) is not int or not 0 <= n < 2**32 for n in (result4, gate))
                or type(registration) is not tuple or len(registration) != 3
                or not cls._object_identity(registration[0])
                or any(type(n) is not int or not 0 <= n < 2**32 for n in registration[1:])):
            raise ValueError('invalid process registration')
        row = cls.replay_process_route(identifier, chain, **route)
        matched = (row['publication_matches'] and record == reloaded and result4 == route['trap_result']
                   and gate != 0 and registration == (route['receiver'], 0xf01234b0, 0xf0181a1c))
        return dict(row, publication_matches=matched, source=row['source'] if matched else None)

    @classmethod
    def replay_snapshot_aliases(cls, events, *, aliases, **snapshot):
        """Injected (base delta, flag epoch, flag value) for the two reads
        relative to r25 and the later s54-relative read, when all execute.
        """
        if (type(aliases) is not tuple or len(aliases) != 3
                or any(type(entry) is not tuple or len(entry) != 3
                       or any(type(n) is not int or not 0 <= n < 2**32 for n in entry)
                       for entry in aliases)):
            raise ValueError('invalid flag aliases')
        row = cls.replay_snapshot_flag(events, **snapshot)
        addresses = tuple((0xfe125144 + delta) & 0xffffffff for delta, _, _ in aliases)
        match = all(entry == (0, *snapshot['written']) for entry in aliases)
        ready = match and row['restart_ready']
        return dict(row, addresses=addresses, aliases_match=match, restart_ready=ready,
                    candidate_spans=row['candidate_spans'] if ready else ())

    @classmethod
    def replay_listener_enqueue(cls, *, option, observed, history, sequence, parent=None,
                                queued, inserted, notified):
        """Replay the FIFO/dependency write before sequence-tree insertion.
        A duplicate may leave a queued item even when the tree is unchanged.
        """
        if (option not in (None, 'enabled', 'disabled') or type(observed) is not int
                or observed not in (0, 1) or type(history) is not tuple or len(history) > 512
                or type(sequence) is not int or not 0 < sequence < 2**63
                or any(type(v) is not bool for v in (queued, inserted, notified))):
            raise ValueError('invalid listener enqueue')
        before = cls.replay_usb_index(history)
        if parent is not None and (type(parent) is not int or parent == sequence
                                   or parent not in dict(before['indexed'])):
            raise ValueError('invalid listener parent')
        threaded = option == 'enabled'
        consistent = observed == int(threaded)
        if not threaded or not consistent or not queued:
            clean = consistent and not threaded and not (history or queued or inserted or notified)
            return dict(threaded=threaded, resync=not clean, orphan=None, release_allowed=False)
        event = ('add', sequence) if parent is None else ('add', sequence, parent)
        duplicate = sequence in dict(before['indexed'])
        if not inserted or duplicate:
            return dict(threaded=True, resync=True, orphan=event, release_allowed=False)
        row = cls.replay_usb_index(history + (event,))
        return dict(row, threaded=True, orphan=None, resync=row['resync'] or notified != (parent is None))

    @classmethod
    def replay_callback_pins(cls, owners, events):
        """One captured callback. Each object needs its own lifetime evidence
        from capture through return. A reused address is a different owner.
        """
        if (type(owners) is not tuple or not 1 <= len(owners) <= 4
                or not all(cls._object_identity(key) for key in owners)
                or len({key[0] for key in owners}) != len(owners)
                or type(events) is not tuple or len(events) > 32):
            raise ValueError('invalid callback owners')
        held, retired = set(), set()
        phase, stable = 0, True
        for event in events:
            if type(event) is str:
                if phase >= 3 or event != ('capture', 'invoke', 'return')[phase]:
                    raise ValueError('invalid callback interval')
                phase += 1
                stable &= held == set(owners)
                continue
            if type(event) is not tuple or len(event) != 2 or not cls._object_identity(event[1]):
                raise ValueError('invalid callback reference')
            op, key = event
            stable &= key in owners
            if op == 'get' and key not in held and key not in retired:
                held.add(key)
            elif op == 'put' and key in held:
                stable &= phase not in (1, 2)
                held.remove(key)
            elif op == 'free' and key not in retired:
                stable &= key not in held and phase == 3
                retired.add(key)
            else:
                raise ValueError('unbalanced callback reference')
        return dict(returned=phase == 3, protected=stable and phase == 3 and not held,
                    device_verified=False)

    @classmethod
    def replay_dual_delivery(cls, publisher, *, item, topic, observed_topic, subscriber,
                             private, events, node, read_status):
        """Check a candidate asynchronous delivery against the subscription
        and the topic read through the dual-channel private object.
        """
        sites = {0x193e0: ('common', 16), 0x3d394: ('vooc', 1), 0x3d140: ('vooc', 3)}
        if (type(publisher) is not int or publisher not in sites or type(item) is not int
                or type(node) is not int or not cls._object_identity(observed_topic)
                or type(read_status) is not int or not -2**31 <= read_status < 2**31):
            raise ValueError('invalid dual delivery')
        row = cls.replay_callback_pins((subscriber, private, topic), events)
        name, expected = sites[publisher]
        match = item == expected and observed_topic == topic and node == subscriber[0]+160
        return dict(row, topic_name=name, delivery_matches=match and row['protected'] and read_status == 0,
                    freshness_verified=False)

    @classmethod
    def replay_rx_capture(cls, child, *, registration, argument, function, reload, events):
        """The IRQ array saves a node pointer, not a copy of its +16/+24 pair."""
        if (type(function) is not int or not 0 < function < 2**64
                or type(reload) is not tuple or len(reload) != 3
                or not all(cls._object_identity(k) for k in reload[:2])
                or type(reload[2]) is not int or not 0 < reload[2] < 2**64):
            raise ValueError('invalid IRQ reload')
        row = cls.replay_callback_pins((child, registration, argument), events)
        return dict(row, capture_matches=row['protected'] and reload == (registration, argument, function))

    @classmethod
    def replay_allocator_close(cls, *, heap, current_heap, hook, backing, confirmation, **removal):
        """A +40 unlock callback can return even if the backing close failed."""
        if (not all(cls._object_identity(k) for k in (heap, current_heap, backing))
                or type(hook) is not int or not 0 <= hook < 2**32
                or (confirmation is not None and (type(confirmation) is not tuple
                    or len(confirmation) != 3 or not cls._object_identity(confirmation[1])
                    or any(type(x) is not int for x in confirmation[::2])))):
            raise ValueError('invalid close observation')
        row = cls.replay_removed_wrapper(**removal)
        site = {0x81618: 0x89964, 0x81930: 0x59d8}[removal['destructor']]
        matched = (heap == current_heap and heap[0] == 0xf04154f0 and hook == 0xf0112184
                   and confirmation == (site, backing, 0))
        return dict(row, completed=row['completed'] and matched, close_site=site)

    @classmethod
    def replay_process_route(cls, identifier, chain, *, route_flag, domain, limit, slot,
                             slot_limit, receiver, invoked, target, **publication):
        """Check the local handle-4 path only. A trap or external provider
        needs a separate trace before the packet can be attributed.
        """
        if (not cls._object_identity(receiver) or not cls._object_identity(invoked)
                or any(type(n) is not int or not 0 <= n < 2**32
                       for n in (route_flag, domain, limit, slot, slot_limit, target))):
            raise ValueError('invalid method 200 route')
        row = cls.replay_process_source(identifier, chain, **publication)
        local = (route_flag == 0 and domain in (0, 1, 4) and 4 <= limit < 2**31
                 and slot == 4 and 4 <= slot_limit < 2**31 and receiver == invoked
                 and target == publication['dispatch'])
        return dict(row, source=row['source'] if local else None,
                    publication_matches=local and row['publication_matches'])

    @classmethod
    def replay_snapshot_flag(cls, events, *, written, sampled, reset, selector, r0, mode,
                             mode5_enabled, blocked, **translation):
        """A nonzero b3+19fc sample must have an observed clear point.
        Flag and snapshot observations share the same restart epoch.
        """
        for pair in (written, sampled, reset):
            if (type(pair) is not tuple or len(pair) != 2
                    or any(type(x) is not int or not 0 <= x < 2**32 for x in pair)):
                raise ValueError('invalid snapshot flag')
        row = cls.replay_translation_restore(events, **translation)
        epoch = translation['epoch']
        if (any(type(n) is not int or not 0 <= n < 2**32 for n in (selector, r0, mode))
                or type(mode5_enabled) is not bool or type(blocked) is not bool):
            raise ValueError('invalid snapshot selector')
        # b3+4e20 consumes a mode in r1. Only later does +4c78 reload
        # a saved thread into r1. The two arguments must not be conflated.
        flag = {1: 1, 4: 2, 5: 3}.get(mode)
        selected = (selector == r0 == 0 and flag is not None and not blocked
                    and (mode != 5 or mode5_enabled))
        consistent = (selected and written == sampled == (epoch, flag)
                      and reset == (epoch, 0) and translation.get('snapshot_clear') is not None)
        ready = consistent and row['restart_ready']
        return dict(row, flag_matches=consistent, restart_ready=ready,
                    candidate_spans=row['candidate_spans'] if ready else ())

    @classmethod
    def replay_usb_listener_vector(cls, events, *, samples, bounds, **transfer):
        """Threaded branch only. Sample closure address, vptr and captured
        queue at installation, invocation and retirement. Check [begin,end).
        """
        row = cls.replay_usb_handle_move(events, **transfer)
        if (type(samples) is not tuple or len(samples) != 3 or type(bounds) is not tuple
                or any(type(k) is not tuple or len(k) != 3
                       or any(type(x) is not int or not 0 < x < 2**64 for x in k)
                       for k in (*samples, bounds))):
            raise ValueError('invalid USB listener observation')
        begin, end, capacity = bounds
        expected = (transfer['stack']+448, 0x2b17a8, transfer['frame']-240)
        slots = tuple(k[0] for k in transfer['moved'])
        exact = (samples == (expected,)*3 and begin < end <= capacity and capacity % 8 == 0
                 and end == begin+8*len(slots)
                 and all(addr == begin+8*i for i, addr in enumerate(slots))
                 and (capacity <= transfer['stack'] or begin >= transfer['frame']+16))
        ready = exact and row['owner_retirable']
        return dict(row, vector_matches=exact, handoff_ready=ready, owner_retirable=ready)

    @classmethod
    def replay_sync_subscribers(cls, message, *, topic_present, changed, subscribers, returns):
        """A synchronous subscriber borrows its own node while the publisher
        retains message ownership. Track explicit disposal by branch and epoch.
        """
        if (not cls._object_identity(message) or type(topic_present) is not bool
                or type(changed) is not bool or (changed and not topic_present)
                or type(subscribers) is not tuple or len(subscribers) > 256
                or type(returns) is not tuple or len(returns) > 256):
            raise ValueError('invalid synchronous publication')
        # For the 0x103c0 caller only. A missing topic leaves the message
        # with the caller. Suppression frees internally at 0x147254.
        site = 0x103dc if not topic_present else (0x147294 if changed else 0x147254)
        if subscribers and not changed:
            raise ValueError('dispatch without notification')
        seen = set()
        delivered = []
        for record in subscribers:
            if (type(record) is not tuple or len(record) != 4
                    or not all(cls._object_identity(k) for k in record[:2])
                    or type(record[2]) is not int or type(record[3]) is not bool
                    or record[0][0] in seen):
                raise ValueError('invalid subscriber snapshot')
            selected, invoked, node, returned = record
            seen.add(selected[0])
            if selected == invoked and node == selected[0]+176 and returned:
                delivered.append(selected)
        for release in returns:
            if (type(release) is not tuple or len(release) != 2
                    or type(release[0]) is not int or not cls._object_identity(release[1])):
                raise ValueError('invalid message return')
        return dict(expected_free=site, delivered=tuple(delivered),
                    accounted=returns == ((site, message),) and len(delivered) == len(subscribers),
                    subscription_lifetime_verified=False)

    @classmethod
    def replay_item_notifications(cls, topic, item, events):
        """Host generation tags follow each message, not just the most recent item.
        A false queue result may leave a worker pending. Only delivery consumes it.
        """
        if type(events) is not tuple or len(events) > 256:
            raise ValueError('invalid notification history')
        updates, routes, pending, delivered = [], {}, {}, []
        published, reading = set(), set()
        outstanding, reclaimed = set(), set()
        sync = None
        for event in events:
            if (type(event) is not tuple or len(event) < 2 or type(event[1]) is not int
                    or event[1] <= 0):
                raise ValueError('invalid notification')
            action, generation = event[:2]
            if action in ('begin', 'finish', 'publish'):
                updates.append(event)
                if action == 'publish':
                    published.add(generation)
            elif action == 'enter_sync' and len(event) == 2 and generation in published and generation not in routes:
                # A direct callback runs while this topic's +104 mutex is held.
                if sync is not None:
                    raise ValueError('same-topic recursive mutex acquisition')
                sync = generation
                routes[generation] = 'direct'
            elif action == 'leave_sync' and len(event) == 2 and generation == sync:
                sync = None
                updates.append(('read', generation))
                delivered.append(generation)
            elif action == 'return_unlinked' and len(event) == 2 and generation in outstanding:
                # Only a separately observed return can account for this orphan.
                outstanding.remove(generation)
                reclaimed.add(generation)
            elif (action == 'notify' and len(event) == 7 and generation in published
                  and generation not in routes):
                changed, direct, linked, queued, priority = event[2:]
                if type(changed) is not bool or type(direct) is not bool:
                    raise ValueError('invalid notification decision')
                if changed and not direct:
                    if (type(linked) is not bool or type(queued) is not bool
                            or type(priority) is not int or not 0 <= priority < 2**32):
                        raise ValueError('invalid notification queue')
                elif linked is not None or queued is not None or priority is not None:
                    raise ValueError('unreachable message queue')
                if not changed:
                    routes[generation] = 'suppressed'
                elif direct:
                    if sync is not None:
                        raise ValueError('same-topic recursive mutex acquisition')
                    routes[generation] = 'direct'
                    updates.append(('read', generation))
                    delivered.append(generation)
                elif not linked:
                    # Either list validation failure still reaches queue_delayed_work_on.
                    routes[generation] = 'unlinked'
                    outstanding.add(generation)
                else:
                    routes[generation] = 'queued' if queued else 'queue_unconfirmed'
                    pending[generation] = priority
            elif (action in ('deliver', 'enter_reader') and len(event) == 2
                  and generation in pending and not reading):
                # Unsigned +4 priority. Equal priorities keep insertion order.
                if min(pending, key=pending.get) != generation:
                    raise ValueError('message is not at the head')
                del pending[generation]
                if action == 'enter_reader':
                    reading.add(generation)
                    continue
                updates.append(('read', generation))
                delivered.append(generation)
            elif action == 'leave_reader' and len(event) == 2 and generation in reading:
                # A callback can synchronously update the same item before consuming it.
                reading.remove(generation)
                updates.append(('read', generation))
                delivered.append(generation)
            else:
                raise ValueError('unmatched notification')
        row = cls.replay_item_publication(topic, item, tuple(updates))
        return dict(row, routes=routes, in_callback=tuple(reading), sync_owner=sync,
                    unaccounted=tuple(sorted(outstanding)), returned=tuple(sorted(reclaimed)),
                    pending=tuple(sorted(pending, key=pending.get)),
                    accepted=tuple(g for g, read in zip(delivered, row['reads']) if read[3]),
                    generation_verified=False)

    @staticmethod
    def _overlapping_writes(writes, *fields):
        """Injected (destination, byte count) records between samples.
        Treat partial and transient overwrites as changes even after restoration.
        """
        if type(writes) is not tuple or len(writes) > 256:
            raise ValueError('invalid write history')
        touched = False
        for span in writes:
            if (type(span) is not tuple or len(span) != 2
                    or any(type(v) is not int or not 0 < v < 2**32 for v in span)
                    or sum(span) > 2**32):
                raise ValueError('invalid write extent')
            start, size = span
            touched |= any(start < address + length and address < start + size
                           for address, length in fields)
        return touched

    @classmethod
    def replay_publish80(cls, *, namespace, local, fallback, wrapper, release=None,
                         hook_samples=None, writes=()):
        """Method 80 attempts in the client-3 path. Each attempt observes retain
        status, slot (None on exhaustion), and the reference tag before rollback.
        The exhaustion hook and the final destructor are separate observations.
        """
        if type(namespace) is not int or not 1 <= namespace <= 255:
            raise ValueError('invalid handle namespace')
        destructors = {b'/sim/': 0x81618, b'/ramfs/': 0x81930}
        if (type(wrapper) is not tuple or len(wrapper) != 4 or type(wrapper[0]) is not bytes
                or wrapper[0] not in destructors
                or any(type(v) is not int or not 0 < v < 2**32 for v in wrapper[1:])):
            raise ValueError('invalid provider, wrapper, epoch or backing descriptor')
        handle, last, attempts, exhausted = None, False, 0, 0
        for index, attempt in enumerate((local, fallback)):
            if attempt is None:
                continue
            if (handle is not None or last or type(attempt) is not tuple or len(attempt) != 3
                    or type(attempt[0]) is not int or attempt[0] not in (-1, 0)):
                raise ValueError('invalid method 80 attempt')
            status, slot, tag = attempt
            attempts += 1
            if status < 0:
                if slot is not None or tag is not None:
                    raise ValueError('publication after failed retain')
            elif slot is None:
                exhausted += 1
                last = cls.replay_dal_put(tag)['release_slot'] == 8
            elif type(slot) is int and 0 <= slot < 65536 and tag is None:
                handle = slot if index else (namespace << 16) | slot
            else:
                raise ValueError('invalid handle slot')
        if not attempts or (release is not None and (not last or type(release) is not tuple
                or len(release) != 6 or any(type(x) is not int for x in release[:5])
                or type(release[5]) is not bool)):
            raise ValueError('invalid wrapper cleanup')
        # A last put at b9+8945c does not itself call the wrapper destructor.
        provider, address, epoch, fd = wrapper
        matched = release == (address, epoch, destructors[provider], fd, 0, True)
        # Both the table image and the branch target must agree on every
        # exhaustion. An unknown hook result cannot establish a valid slot.
        if hook_samples is not None and (type(hook_samples) is not tuple
                or len(hook_samples) != exhausted
                or any(type(pair) is not tuple or len(pair) != 2
                       or any(type(x) is not int or not 0 <= x < 2**32 for x in pair)
                       for pair in hook_samples)):
            raise ValueError('invalid exhaustion observations')
        overwritten = cls._overlapping_writes(writes, (0xf03d623c, 4))
        stable = not exhausted or (not overwritten
                                   and hook_samples == ((0xf0181688, 0xf0181688),)*exhausted)
        return dict(handle=handle if stable else None, attempts=attempts, last_put=last,
                    hook_matches=stable, default_hook_results=(-1,) * exhausted,
                    cleanup_observed=matched, backing_close_verified=False)

    @classmethod
    def replay_removed_wrapper(cls, *, site, expected, compared, removed, tag, destructor,
                               completed=()):
        """Two dispatchers tail-call ef70. A retry can remove a different
        object, even if the reused address is unchanged. Keys include epochs.
        """
        if (type(site) is not int or site not in (0xd598, 0xe108)
                or not all(cls._object_identity(k) for k in (expected, compared, removed))
                or type(destructor) is not int or destructor not in (0x81618, 0x81930)):
            raise ValueError('invalid wrapper removal')
        last = cls.replay_dal_put(tag)['release_slot'] == 8
        matched = last and compared == removed == expected
        order = ('backing_closed', 'allocator_returned', 'destructor_returned')
        if (type(completed) is not tuple or len(completed) > len(order)
                or any(type(e) is not tuple or len(e) != 2 or e[0] != order[i]
                       or not cls._object_identity(e[1]) for i, e in enumerate(completed))):
            raise ValueError('invalid destructor trace')
        return dict(slot_reloaded=compared != removed, last_put=last,
                    destructor_target=destructor if matched else None,
                    completed=matched and completed == tuple((op, expected) for op in order),
                    backing_close_verified=False)

    @classmethod
    def replay_process_source(cls, identifier, chain, *, trap_result, generation, packet,
                              dispatch, published, **directory):
        """b9+77b2c passes sp+148 as argument r5. The 36-byte copy to +32
        carries the sp+168 result at offset 20. Bind it to one publication.
        """
        if (type(trap_result) is not int or not -2**31 <= trap_result < 2**31
                or type(generation) is not int or not 0 < generation < 2**32
                or type(packet) is not bytes or len(packet) > 36
                or type(dispatch) is not int or not 0 <= dispatch < 2**32
                or not cls._object_identity(published)):
            raise ValueError('invalid process source record')
        row = cls.replay_directory_call(identifier, chain, **directory)
        copied = int.from_bytes(packet[20:24], 'little') if len(packet) == 36 else None
        match = (trap_result > 0 and copied == trap_result and dispatch == 0xf0181a1c
                 and published == directory['current'] and row['source'] == (copied, generation))
        return dict(row, source=row['source'] if match else None, copied52=copied,
                    publication_matches=match, dispatch_verified=False)

    @classmethod
    def replay_directory_call(cls, identifier, chain, *, selector, current, heads, pinned):
        """At b9+2a254 the code pointer is read before the node reload at
        +2a25c. The post-call scan matches function and argument, not epoch.
        Each head sample is (node address, epoch, function, argument).
        """
        row = cls.replay_dispatch_source(identifier, chain, selector=selector, current=current)
        if (not row['via_attach'] or type(pinned) is not bool
                or type(heads) is not tuple or len(heads) != 3
                or any(type(h) is not tuple or len(h) != 4 or not cls._object_identity(h[:2])
                       or type(h[2]) is not int or not 0 < h[2] < 2**32
                       or type(h[3]) is not int or not 0 <= h[3] < 2**32 for h in heads)):
            raise ValueError('invalid directory observations')
        same_pair = heads[1][2:] == heads[2][2:]
        stable = row['source'] is not None and pinned and len(set(heads)) == 1
        return dict(row, same_pair=same_pair, callback_stable=stable,
                    source=row['source'] if stable else None)

    @classmethod
    def replay_dispatch_source(cls, identifier, chain, *, selector, current):
        """Records contain (+16 id, object key, +52 handle key). The first
        lookup stops on a match. The callback directory scan continues.
        """
        if (type(identifier) is not int or not 0 <= identifier < 2**32
                or type(chain) is not tuple or len(chain) > 256
                or type(selector) is not int or selector not in (0, 1, 2)
                or not cls._object_identity(current)):
            raise ValueError('invalid source lookup')
        matches, seen = [], set()
        for record in chain:
            if (type(record) is not tuple or len(record) != 3 or type(record[0]) is not int
                    or not 0 <= record[0] < 2**32 or not cls._object_identity(record[1])
                    or not cls._object_identity(record[2]) or record[1][0] in seen):
                raise ValueError('invalid or cyclic source chain')
            seen.add(record[1][0])
            if record[0] == identifier:
                matches.append(record)
        # Selector zero asks for the id-3 directory, initially a static
        # default, which a matching chain node can override.
        directory = identifier if selector else 3
        ambiguous = len(matches) > 1 or sum(r[0] == directory for r in chain) > 1
        stable = not ambiguous and len(matches) == 1 and matches[0][1] == current
        return dict(source=matches[0][2] if stable else None, ambiguous=ambiguous,
                    via_attach=selector != 0, directory_id=directory,
                    reference_verified=False)

    @classmethod
    def replay_attach_call(cls, site, *, source, current, status, saved_owner=None,
                           current_owner=None, reloaded=None, **window):
        """Sample (handle, epoch) before op 27 and again at its first dereference."""
        if (type(site) is not int or site not in (0x7fd68, 0x7ff3c)
                or type(status) is not int or not -2**31 <= status < 2**31
                or any(type(pair) is not tuple or len(pair) != 2
                       or any(type(v) is not int or not 0 < v < 2**32 for v in pair)
                       for pair in (source, current))):
            raise ValueError('invalid attach caller')
        row = cls.replay_attach_window(**window)
        stable = source == current and source[0] == window['handle']
        if site == 0x7ff3c:
            # Saved +52 belongs to the incoming object. Context +52 is written
            # separately at 0x7ff28 and cannot stand in for that observation.
            for pair in (saved_owner, current_owner, reloaded):
                if (type(pair) is not tuple or len(pair) != 2
                        or any(type(v) is not int or not 0 < v < 2**32 for v in pair)):
                    raise ValueError('missing source owner or reload')
            stable = (stable and saved_owner == current_owner and saved_owner[0] == window['owner']
                      and reloaded == source)
        elif saved_owner is not None or current_owner is not None or reloaded is not None:
            raise ValueError('no saved object on operation 26')
        ready = stable and row['attached'] and status == 0
        return dict(row, attached=ready, source_stable=stable,
                    source_kind='operation26' if site == 0x7fd68 else 'saved52',
                    inherited=row['inherited'] if ready else window['previous_byte'])

    @classmethod
    def replay_rx_retry(cls, failed, events, *, old, revoked, count, replacement, online):
        """Old and replacement identities include an allocation epoch. Property
        lookup failure returns before the parent table store at 0x12e754.
        """
        for key in (old, replacement):
            if key is not None and (type(key) is not tuple or len(key) != 2
                    or any(type(v) is not int or not 0 < v < 2**64 for v in key)):
                raise ValueError('invalid RX identity')
        if (old is None or type(revoked) is not bool or type(online) is not bool
                or type(count) is not int or not -4095 <= count <= 256
                or ((online or count < 0) and replacement is not None)):
            raise ValueError('invalid RX retry')
        row = cls.replay_rx_rollback(failed, events)
        if not row['freed']:
            raise ValueError('unfinished RX rollback')
        stored = not online and count >= 0
        parent = replacement if stored else (None if revoked else old)
        safe = (row['drained'] and revoked and stored and count > 0
                and replacement is not None and replacement[1] > old[1])
        return dict(row, parent=parent, parent_pointer_cleared=revoked or (stored and parent is None),
                    stale_parent=parent == old, retry_safe=safe, online_verified=False)

    @classmethod
    def replay_rx_init_work(cls, failed, events, *, children, result, budget, queued,
                            observed_online, **retry):
        """Observe (table identity, child slot, init status) in invocation order."""
        row = cls.replay_rx_retry(failed, events, **retry)
        if (type(children) is not tuple or len(children) > 256
                or type(result) is not int or not -4095 <= result <= 0
                or type(budget) is not int or not 0 <= budget <= 3000
                or type(observed_online) is not bool):
            raise ValueError('invalid wireless init observations')
        again = result == -11 and budget > 0
        if (again and type(queued) is not bool) or (not again and queued is not None):
            raise ValueError('invalid wireless requeue')
        complete = row['retry_safe'] and len(children) == retry['count']
        for index, child in enumerate(children):
            if (type(child) is not tuple or len(child) != 3 or type(child[0]) is not tuple
                    or len(child[0]) != 2 or any(type(v) is not int for v in child[0])
                    or type(child[1]) is not int or type(child[2]) is not int):
                raise ValueError('invalid RX child')
            complete &= child == (row['parent'], index, 0)
        return dict(row, retry_requested=again, retry_queued=queued is True,
                    remaining=0 if result == 0 else budget-int(again),
                    online_consistent=complete and result == 0 and observed_online)

    @classmethod
    def replay_rx_irq_release(cls, child, *, irq, events):
        """One virtual IRQ registration. Copying its node under RCU and
        executing it after unlock are different lifetime intervals.
        """
        if (not cls._object_identity(child) or type(irq) is not int or irq not in (0, 7, 15, 19, 20)
                or type(events) is not tuple or len(events) > 512):
            raise ValueError('invalid virtual IRQ trace')
        readers, pending = set(), set()
        detached = grace = freed = unsafe = False
        for event in events:
            if event == 'unlink' and not detached:
                detached = True
            elif event == 'grace' and detached and not grace and not readers:
                grace = True
            elif event == 'free' and grace and not freed:
                unsafe |= bool(pending)
                freed = True
            elif type(event) is tuple and len(event) == 3:
                action, token, owner = event
                if type(token) is not int or token <= 0 or not cls._object_identity(owner):
                    raise ValueError('invalid IRQ reader')
                unsafe |= owner != child
                if action == 'copy' and not detached and token not in readers | pending:
                    readers.add(token)
                elif action == 'unlock' and token in readers:
                    readers.remove(token)
                    pending.add(token)
                elif action == 'return' and token in pending:
                    pending.remove(token)
                else:
                    raise ValueError('invalid IRQ callback order')
            else:
                raise ValueError('invalid IRQ release order')
        return dict(grace=grace, pending=len(readers)+len(pending), unsafe=unsafe,
                    drained=freed and not unsafe and not pending, device_verified=False)

    @classmethod
    def replay_rx_exit(cls, parent_online, children, *, count, borrowed, released):
        """Each child records lookup and invocation keys, exit status and
        observed online byte. A virtual success may hide failed child exits.
        """
        if (type(parent_online) is not int or not 0 <= parent_online <= 255
                or type(count) is not int or not 0 <= count <= 256
                or type(children) is not tuple or len(children) > count
                or any(type(n) is not int for n in (borrowed, released))
                or not 0 <= released <= borrowed):
            raise ValueError('invalid virtual exit')
        failures = []
        for slot, child in enumerate(children):
            if (type(child) is not tuple or len(child) != 4
                    or not all(cls._object_identity(k) for k in child[:2])
                    or type(child[2]) is not int or not -4095 <= child[2] <= 0
                    or type(child[3]) is not int or not 0 <= child[3] <= 255):
                raise ValueError('invalid child exit')
            if child[0] != child[1] or child[2] or child[3]:
                failures.append(slot)
        if parent_online != 1 and children:
            raise ValueError('child exit skipped')
        return dict(parent_result=0, cleared=parent_online == 1,
                    inconsistent_children=tuple(failures), readers=borrowed-released,
                    exit_consistent=0 < len(children) == count and not failures and borrowed == released,
                    irq_drain_verified=False)

    @staticmethod
    def _object_identity(key):
        return (type(key) is tuple and len(key) == 2
                and all(type(x) is int and 0 < x < 2**32 for x in key))

    @classmethod
    def _root_context_matches(cls, root, restored, current, restore_pc, entry):
        if (not cls._object_identity(root)
                or any(k is not None and not cls._object_identity(k) for k in (restored, current))
                or any(type(x) is not int or not 0 <= x < 2**32 for x in (restore_pc, entry))):
            raise ValueError('invalid dispatch context')
        return current == restored == root and restore_pc == 0xfe0018c4 and entry == 0xf0100008

    @classmethod
    def replay_resume_dispatch(cls, root, *, saved_thread, loaded_thread, hardware_thread,
                               assigned_thread, selector, argument, **context):
        """The b3 resume branch passes a saved object in r1 with r0 zero.
        It does not choose another ready-queue head at the branch itself.
        """
        if (type(selector) is not int or not 0 <= selector < 2**32
                or not all(cls._object_identity(key) for key in (argument, saved_thread, loaded_thread))):
            raise ValueError('invalid resume object')
        if any(type(x) is not int or not 0 <= x <= 255 for x in (hardware_thread, assigned_thread)):
            raise ValueError('invalid thread assignment')
        matches = cls._root_context_matches(root, **context)
        stable = (selector == 0 and root == argument == saved_thread == loaded_thread
                  and assigned_thread == hardware_thread != 255)
        return dict(saved_matches=stable, context_matches=stable and matches,
                    first_execution_verified=False)

    @classmethod
    def replay_root_dispatch(cls, root, queues, *, restored, entry, current, restore_pc, priority=1):
        """Each ready queue holds (thread address, epoch) pairs in FIFO order.
        This models selection and context restore, never execution of the entry.
        """
        matches = cls._root_context_matches(root, restored, current, restore_pc, entry)
        if type(queues) is not dict or type(priority) is not int or not 0 <= priority <= 255:
            raise ValueError('invalid dispatch')
        seen = {root[0]}
        for level, fifo in queues.items():
            if (type(level) is not int or not 0 <= level < 255 or type(fifo) is not tuple
                    or not fifo or len(fifo) > 256):
                raise ValueError('invalid ready queue')
            for key in fifo:
                if not cls._object_identity(key) or key[0] in seen:
                    raise ValueError('ambiguous ready identity')
                seen.add(key[0])
        ready = queues.copy()
        if priority != 255:
            ready[priority] = ready.get(priority, ()) + (root,)
        level = min(ready, default=511)
        selected = ready[level][0] if ready else None
        return dict(priority=level, selected=selected, enqueued=priority != 255,
                    context_matches=selected == root and matches,
                    first_execution_verified=False)

    @classmethod
    def replay_item_publication(cls, topic, item, events):
        """One refresh per generation. Publish/read are atomic under the item rwlock.
        The callback mutex ends before publication, so writers may finish out of order.
        """
        if type(events) is not tuple or len(events) > 256:
            raise ValueError('invalid MMS publication trace')
        pending, seen, reads = {}, set(), []
        published = active = None
        highest = 0
        for e in events:
            if (type(e) is not tuple or len(e) not in (2, 6)
                    or type(e[1]) is not int or e[1] <= 0):
                raise ValueError('invalid MMS refresh')
            action, generation = e[:2]
            if action == 'begin' and len(e) == 2 and active is None and generation > highest:
                active = highest = generation
            elif action == 'finish' and len(e) == 6 and generation == active:
                slots, status, written, value = e[2:]
                if type(value) is not int or not 0 <= value < 2**64:
                    raise ValueError('invalid item output')
                result = cls.replay_dual_item(topic, item, initial=False, mode=1,
                    override=False, slots=slots, status=status, written=written)
                pending[generation] = (value if written else 0, result['usable_sample'])
                active = None
            elif action == 'publish' and len(e) == 2 and generation in pending:
                published = (generation, *pending.pop(generation))
                seen.add(generation)
            elif action == 'read' and len(e) == 2 and generation in seen:
                current, value, ok = published
                reads.append((generation, current, value, ok and current == generation == highest))
            else:
                raise ValueError('invalid MMS lock order')
        return dict(reads=tuple(reads), writers_idle=active is None and not pending,
                    independent_feedback=False)

    @classmethod
    def replay_registered_file(cls, path, *, registrations, prefix=b''):
        """Replay linked method 150 nodes in successful publication order.
        Each record holds prefix, load epoch, registration status and injected open result.
        """
        handlers = {b'/sim/': 0x8167c, b'/ramfs/': 0x8198c}
        if type(registrations) is not tuple or len(registrations) > 256:
            raise ValueError('invalid provider history')
        nodes = []
        for record in registrations:
            if (type(record) is not tuple or len(record) != 4 or type(record[0]) is not bytes
                    or record[0] not in handlers or type(record[1]) is not int
                    or not 0 < record[1] < 2**32 or type(record[2]) is not int
                    or record[2] not in (-1, 0)):
                raise ValueError('invalid method 150 node')
            name, epoch, status, opened = record
            if status == 0:
                nodes.append((name, handlers[name], epoch, opened))
            elif opened is not None:
                raise ValueError('open on failed registration')
        return cls.replay_file_provider(path, prefix, tuple(reversed(nodes)))

    @classmethod
    def replay_wrapper_close(cls, provider, handle, *, wrapper, slots, release):
        """Only a traced method 3 -> 81 path. Release is (address, epoch, callback,
        backing descriptor, backing status, wrapper freed), independent of method 3 status.
        """
        destructors = {b'/sim/': 0x81618, b'/ramfs/': 0x81930}
        if (type(provider) is not bytes or provider not in destructors
                or type(wrapper) is not tuple or len(wrapper) != 3
                or any(type(v) is not int or not 0 < v < 2**32 for v in wrapper)
                or (provider == b'/sim/' and wrapper[2] <= 2)):
            raise ValueError('invalid provider wrapper')
        row = cls.replay_object_close81(handle, slots=slots)
        last = (row['removed'] == wrapper[0] and not row['identity_changed']
                and row['put']['release_slot'] == 8)
        confirmed = False
        if release is not None:
            if (type(release) is not tuple or len(release) != 6
                    or any(type(v) is not int for v in release[:5]) or type(release[5]) is not bool):
                raise ValueError('invalid destructor record')
            expected = (*wrapper[:2], destructors[provider], wrapper[2])
            confirmed = last and release[:4] == expected and release[4] == 0 and release[5]
        return dict(row, last_put=last, release_matched=confirmed)

    @classmethod
    def replay_attach_window(cls, *, caller_profiles, caller_flags, pins, **attachment):
        """Operation 27 compares +60 with 4, 1 and 0 on separate profile loads.
        Host pins cover lookup, the first +96 read and publication through +64.
        """
        if (type(caller_profiles) is not tuple or len(caller_profiles) != 3
                or any(type(x) is not int or not 0 <= x < 7 for x in caller_profiles)
                or type(caller_flags) is not int or not 0 <= caller_flags < 256
                or type(pins) is not tuple or len(pins) != 3 or any(type(p) is not bool for p in pins)):
            raise ValueError('invalid attach observations')
        row = cls.replay_thread_attach(**attachment)
        admitted = any(v == test for v, test in zip(caller_profiles, (4, 1, 0))) and bool(caller_flags & 4)
        ready = admitted and len(set(caller_profiles)) == 1 and all(pins) and row['attached']
        return dict(row, admitted=admitted, attached=ready,
                    inherited=row['inherited'] if ready else attachment['previous_byte'])

    @staticmethod
    def replay_rx_rollback(failed, events):
        """The failed child and all earlier slots are zeroed backwards.
        An online flag blocks new resolution but cannot recall a borrowed child.
        """
        if type(failed) is not int or not 0 <= failed < 256 or type(events) is not tuple or len(events) > 512:
            raise ValueError('invalid RX rollback')
        readers = set()
        next_slot = failed
        freed = unsafe = False
        for event in events:
            if event == 'free' and not freed and next_slot == -1:
                unsafe |= bool(readers)
                freed = True
            elif (type(event) is tuple and len(event) == 2
                  and type(event[1]) is int and event[1] >= 0):
                action, index = event
                if action == 'borrow' and not freed and index < failed and index <= next_slot and index not in readers:
                    readers.add(index)
                elif action == 'return' and index in readers:
                    readers.remove(index)
                elif action == 'zero' and index == next_slot:
                    unsafe |= index in readers
                    next_slot -= 1
                else:
                    raise ValueError('invalid RX slot order')
            else:
                raise ValueError('invalid RX rollback event')
        return dict(freed=freed, overlap=unsafe, drained=freed and not unsafe,
                    parent_pointer_cleared=False, retry_safe=False)

    @classmethod
    def replay_translation_restore(cls, events, *, saved, restored, last,
                                   last_steps=None, readback=None, read_site=None, snapshot_clear=None, **restart):
        """Compare raw entries, without attributing an undecoded write to live hardware.
        Each observation contains (snapshot base, epoch, bytes).
        """
        for record, size in ((saved, 2048), (restored, 2040), (last, 8)):
            if (type(record) is not tuple or len(record) != 3
                    or any(type(v) is not int or not 0 <= v < 2**32 for v in record[:2])
                    or type(record[2]) is not bytes or len(record[2]) != size):
                raise ValueError('invalid TLB observation')
        # b1+0xb40 and +0xb44 are separate calls. A matching source
        # buffer does not demonstrate the operation or a subsequent readback.
        expected = ('clear255', 'isync', 'load255', 'apply255', 'readback255')
        if last_steps is not None and (type(last_steps) is not tuple
                                       or last_steps != expected[:len(last_steps)]):
            raise ValueError('invalid last translation order')
        row = cls.replay_root_pages(events, **restart)
        match = (saved[:2] == restored[:2] == (0xfe1251a0, restart['epoch'])
                 and last[:2] == (saved[0]+2040, saved[1]) and any(saved[2])
                 and saved[2] == restored[2]+last[2])
        if readback is not None and (type(readback) is not tuple or len(readback) != 3
                or any(type(v) is not int for v in readback[:2])
                or type(readback[2]) is not bytes or len(readback[2]) != 8):
            raise ValueError('invalid indexed translation read')
        # The six known calls to snapshot loops can also return matching
        # bytes. They cannot substitute for an indexed post-apply observation.
        if read_site is not None and (type(read_site) is not int or read_site not in
                (0x1770, 0x17c8, 0x211c, 0x22d0, 0x23cc, 0x24ec, 0x2f34)):
            raise ValueError('unknown translation reader')
        # b3+1a08 can clear the entire 2048-byte source. A subsequent
        # snapshot of those zeros is not an independent translation read.
        if snapshot_clear is not None and (type(snapshot_clear) is not int
                or last_steps is None or not 0 <= snapshot_clear <= len(last_steps)):
            raise ValueError('invalid snapshot clear point')
        ordered = (last_steps == expected and read_site == 0x2f34
                   and (snapshot_clear is None or snapshot_clear == len(expected))
                   and readback == (255, restart['epoch'], last[2]))
        ready = match and ordered and row['restart_ready']
        return dict(row, snapshot_matches=match, last_confirmed=ordered and match, restart_ready=ready,
                    candidate_spans=row['candidate_spans'] if ready else ())

    @classmethod
    def replay_worker_exception(cls, site, status, allocations, releases, *, workers, shutdown,
                                destroy_after=None):
        """A failed create transfers nothing. Older joinable objects survive separately."""
        failure = cls.replay_create_failure(site, status, allocations, releases)
        if type(workers) is not tuple or type(shutdown) is not tuple or (not workers and shutdown):
            raise ValueError('invalid prior workers')
        pending = (cls.replay_usb_workers(shutdown, workers=workers)['pending_workers']
                   if workers else ())
        # The owner destroys shared synchronization objects before the
        # reverse thread-destructor loop. A later join cannot repair that gap.
        if destroy_after is not None and (type(destroy_after) is not int
                or not 0 <= destroy_after <= len(shutdown)):
            raise ValueError('invalid owner destruction point')
        at_destroy = (cls.replay_usb_workers(shutdown[:destroy_after], workers=workers)['pending_workers']
                      if workers and destroy_after is not None else ())
        return dict(failure, joinable=pending, pending_at_destruction=at_destroy,
                    terminate_on_destruction=bool(pending or at_destroy),
                    resources_drained=not pending and not at_destroy and failure['cleanup_confirmed'],
                    termination_observed=False)

    @staticmethod
    def replay_create_failure(site, status, allocations, releases):
        """Track the two pre-thread allocations and optional replacement vector.
        No worker owns a failed create. Reclamation needs explicit caller evidence.
        """
        kinds = ('tls', 'capture') if site == 0x1352c0 else ('vector', 'tls', 'capture')
        if (type(site) is not int or site not in (0x1352c0, 0x135370)
                or type(status) is not int or not 0 < status < 2**31
                or type(allocations) is not tuple or len(allocations) != len(kinds)
                or type(releases) is not tuple):
            raise ValueError('invalid worker creation failure')
        held = {}
        for kind, record in zip(kinds, allocations):
            if (type(record) is not tuple or len(record) != 3
                    or any(type(v) is not int or not 0 < v < 2**64 for v in record)):
                raise ValueError('invalid caller allocation')
            address, epoch, size = record
            if (address+size > 2**64 or size % 8 or (kind == 'tls' and size != 8)
                    or (kind == 'capture' and size != 24)
                    or any(a < address+size and address < a+n for a, _, n in held.values())):
                raise ValueError('invalid allocation extent')
            held[kind] = record
        destructed = False
        for event in releases:
            if (type(event) is not tuple or len(event) != 4 or type(event[0]) is not str
                    or any(type(v) is not int for v in event[1:])):
                raise ValueError('invalid unwind event')
            if event[0] == 'destroy_tls' and not destructed and held.get('tls') == event[1:]:
                destructed = True
            elif held.get(event[0]) == event[1:]:
                del held[event[0]]
            else:
                raise ValueError('unexpected caller release')
        return dict(outstanding=tuple(held), worker_started=False, tls_installed=False,
                    caller_reclaimed=not held, destructor_observed=destructed,
                    cleanup_confirmed=destructed and not held, handoff_ready=False)

    @staticmethod
    def replay_dual_item(topic, item, *, initial, mode, override, slots, status, written):
        """Track item +24 before and under the mutex. A cache copy alone has no epoch."""
        bindings = {('common', 16): 0x1e934, ('vooc', 1): 0x38628, ('vooc', 3): 0x38820}
        if (type(topic) is not str or type(item) is not int or (topic, item) not in bindings
                or any(type(v) is not bool for v in (initial, override, written))
                or type(mode) is not int or not 0 <= mode <= 255 or type(slots) is not tuple
                or any(type(v) is not int or not 0 <= v < 2**64 for v in slots)):
            raise ValueError('invalid dual channel item')
        refresh = not override and (mode == 1 or (initial and topic == 'common'))
        if refresh:
            if len(slots) != 2 or type(status) is not int or not -2**31 <= status < 2**31:
                raise ValueError('missing update observations')
        elif slots or status is not None or written:
            raise ValueError('unexpected callback on cache path')
        match = refresh and slots == (bindings[topic, item],)*2
        return dict(cache_offset=120 if override else 96, update_requested=refresh,
                    callback_matches=match, usable_sample=match and status == 0 and written,
                    private_release_verified=False, independent_feedback=False)

    @staticmethod
    def replay_file_provider(path, prefix, records, *, copied=True):
        """Host records are (comparison bytes, provider address, epoch, return value).
        Input strings exclude their terminators. No path is opened or normalized.
        """
        if (type(path) is not bytes or not path or b'\0' in path
                or type(prefix) is not bytes or b'\0' in prefix or len(prefix) > 15
                or type(copied) is not bool or type(records) is not tuple or len(records) > 256):
            raise ValueError('invalid method 151 inputs')
        direct, joined = [], []
        for record in records:
            if (type(record) is not tuple or len(record) != 4 or type(record[0]) is not bytes
                    or not record[0] or b'\0' in record[0]
                    or any(type(v) is not int or not 0 < v < 2**32 for v in record[1:3])
                    or type(record[3]) is not int or not -2**31 <= record[3] < 2**31):
                raise ValueError('invalid file provider')
            if path.startswith(b'/') and path.startswith(record[0]):
                direct.append(record)
            if prefix.startswith(record[0]):
                joined.append(record)
        # The joined buffer uses both lengths including their NUL bytes.
        fits = len(path)+1 <= 513 and (bool(direct) or len(prefix)+len(path)+2 <= 513)
        hits = (direct or joined) if copied and fits else []
        calls = hits[:1] if direct else hits
        return dict(calls=tuple(r[1:3] for r in calls), result=calls[-1][3] if calls else -1,
                    candidate_owner=hits[0][1:3] if len(hits) == 1 and hits[0][3] > 0 else None,
                    provider_verified=False)

    @classmethod
    def replay_failed_maps(cls, primary, secondary, maps, closes):
        """Method 3 results are injected observations, independent of r27."""
        row = cls.replay_descriptor_route(primary, secondary, maps)
        expected = (primary,) if secondary == -1 else (primary, secondary)
        if (not row['map_failed'] or type(closes) is not tuple or len(closes) > len(expected)
                or any(type(item) is not tuple or len(item) != 2 or type(item[0]) is not int
                       or item[0] != expected[i] or type(item[1]) is not int
                       or not -2**31 <= item[1] < 2**31 for i, item in enumerate(closes))):
            raise ValueError('unexpected map cleanup')
        pending = tuple(fd for i, fd in enumerate(expected) if i >= len(closes) or closes[i][1])
        return dict(row, launch_status=-12, pending_closes=pending,
                    cleanup_confirmed=not pending and len(set(expected)) == len(expected)
                    and min(expected) >= 0, device_release_verified=False)

    @classmethod
    def replay_reader_profile(cls, handle, before, after, *, profiles, pin_window, mask_reads,
                              same_object=False, writes=()):
        """Three (caller profile, target profile, revision) observations bracket lookup and use."""
        masks = (0x7f, 0x7e, 0, 0, 0x68, 0, 0)
        if (type(profiles) is not tuple or len(profiles) != 3
                or any(type(p) is not tuple or len(p) != 3
                       or any(type(x) is not int or not 0 <= x < 7 for x in p[:2])
                       or type(p[2]) is not int or p[2] <= 0 for p in profiles)
                or type(pin_window) is not tuple or len(pin_window) != 3
                or any(type(flag) is not bool for flag in pin_window)):
            raise ValueError('invalid profile history')
        caller, target, _ = profiles[1]
        if (type(mask_reads) is not tuple or len(mask_reads) != 3
                or any(type(x) is not int or not 0 <= x < 2**32 for x in mask_reads)):
            raise ValueError('invalid permission samples')
        base = 0xfe010f18
        overwritten = cls._overlapping_writes(writes, (base + 64*caller + 40, 4),
                                               (base + 64*target + 60, 1))
        stable = not overwritten and len(set(profiles)) == 1 and mask_reads == (masks[caller],)*3
        row = cls.replay_handle_read(handle, before, after, same_object=same_object,
                                     permitted=bool(masks[caller] & (1 << target)),
                                     pinned=stable and all(pin_window))
        return dict(row, profile_stable=stable, mask=masks[caller], overwritten=overwritten,
                    attachment_ready=row['glink_link'] not in (None, 0) and pin_window[0])

    @classmethod
    def replay_root_pages(cls, events, *, pages, indirect_entry, **restart):
        """Sorted b10 page runs (VA, PA, page count, epoch) covering the entire clear."""
        if (type(pages) is not tuple or len(pages) > 4096
                or type(indirect_entry) is not int or not 0 <= indirect_entry < 2**32):
            raise ValueError('invalid root mapping')
        cursor = 0xf040d000
        matches = indirect_entry == restart['root_entry']
        for run in pages:
            if (type(run) is not tuple or len(run) != 4
                    or any(type(x) is not int or not 0 <= x < 2**32 for x in run)
                    or not run[2] or run[0] % 4096 or run[1] % 4096):
                raise ValueError('invalid page run')
            va, pa, count, epoch = run
            end = va + count * 4096
            matches &= (0xf03b3000 <= va <= cursor < end <= 0xf0e9e000
                        and (va == cursor or cursor == 0xf040d000)
                        and va - 0xf03b3000 == pa - 0x9e6b3000 and epoch == restart['epoch'])
            cursor = end
        row = cls.replay_root_restart(events, **restart)
        matches &= cursor == 0xf0e9e000
        return dict(row, pages_match=matches, restart_ready=matches and row['restart_ready'],
                    candidate_spans=row['candidate_spans'] if matches else ())

    @classmethod
    def replay_usb_allocations(cls, events, *, allocations, **owner):
        """Follow (worker, epoch, thread_struct, capture) through independent releases.
        A failed setspecific needs explicit recovery after loop return. These
        records model an adapter contract, not observed firmware cleanup.
        """
        if (type(events) is not tuple or len(events) > 256 or type(allocations) is not tuple
                or len(allocations) != len(owner['workers'])):
            raise ValueError('invalid allocation trace')
        slots, ranges = {}, []
        for item in allocations:
            if (type(item) is not tuple or len(item) != 4
                    or any(type(x) is not int or not 0 < x < 2**64 for x in item)
                    or item[0] not in owner['workers'] or item[0] in slots):
                raise ValueError('invalid allocation')
            tid, epoch, tls, capture = item
            for start, size in ((tls, 8), (capture, 24)):
                if start + size > 2**64 or any(a < start+size and start < b for a, b in ranges):
                    raise ValueError('overlapping worker storage')
                ranges.append((start, start+size))
            slots[tid] = dict(tls=(epoch, tls), capture=(epoch, capture))
        trace, failed, exited, destroyed = [], set(), set(), set()
        for event in events:
            if type(event) is tuple and len(event) == 4:
                action, tid, epoch, address = event
                if (action not in ('tls_free', 'fallback_free', 'capture_free')
                        or any(type(x) is not int for x in event[1:]) or tid not in exited):
                    raise ValueError('invalid release')
                field = 'capture' if action == 'capture_free' else 'tls'
                if (slots[tid].get(field) != (epoch, address)
                        or action == 'tls_free' and tid not in destroyed
                        or field == 'tls' and (action == 'fallback_free') != (tid in failed)):
                    raise ValueError('stale or mismatched release')
                del slots[tid][field]
                continue
            if type(event) is tuple and len(event) == 2:
                action, tid = event
                if action in ('tls_fail', 'exit', 'tls_destroy') and (type(tid) is not int or tid not in slots):
                    raise ValueError('unknown allocation owner')
                if action == 'tls_destroy':
                    destroyed.add(tid)
                if action == 'tls_fail':
                    failed.add(tid)
                if action == 'exit':
                    exited.add(tid)
            trace.append(event)
        row = cls.replay_usb_tls(tuple(trace), **owner)
        outstanding = tuple((tid, kind) for tid, fields in slots.items() for kind in fields)
        return dict(row, outstanding=outstanding, fallback_workers=tuple(sorted(failed)),
                    storage_released=not outstanding, device_cleanup_verified=False,
                    owner_retirable=row['owner_retirable'] and not outstanding,
                    handoff_ready=row['handoff_ready'] and not outstanding)

    @classmethod
    def replay_descriptor_route(cls, primary, secondary, maps, **launch):
        """Map attempts contain (fd, result address). Only the first open feeds ELF."""
        if (any(type(fd) is not int or not -2**31 <= fd < 2**31 for fd in (primary, secondary))
                or type(maps) is not tuple or len(maps) > 2 or (primary <= 0 and maps)):
            raise ValueError('invalid descriptor route')
        failed = False
        for attempt in maps:
            if (failed or type(attempt) is not tuple or len(attempt) != 2
                    or any(type(x) is not int for x in attempt) or attempt[0] != primary
                    or not -1 <= attempt[1] < 0xffffffff):
                raise ValueError('unexpected ELF map')
            failed = attempt[1] == -1
        row = dict(method12=primary <= 0, close_candidate=primary if failed else None,
                   map_failed=failed, candidate_elr=None)
        if maps and not failed:
            image = cls.replay_launch_image(fd=primary, **launch)
            if len(maps) == (2 if image['mapped_dynamic'] else 1):
                row.update(image)
        return row

    @staticmethod
    def replay_handle_read(handle, before, after, *, same_object, permitted, pinned):
        """Injected snapshots are (address, epoch, handle, live, group, link96).
        Neither the lookup lock nor GLINK's distinct local lock pins the result.
        """
        if (type(handle) is not int or not 0 < handle < 2**32
                or any(type(v) is not bool for v in (same_object, permitted, pinned))):
            raise ValueError('invalid reader')
        for record in (before, after):
            if record is not None and (type(record) is not tuple or len(record) != 6
                    or any(type(x) is not int or not 0 <= x < 2**32 for x in record)
                    or not record[0] or not record[1]):
                raise ValueError('invalid handle snapshot')
        found = before is not None and before[2] == handle and before[3] != 0
        stable = found and pinned and before == after
        result = -1 if not found else None
        if stable:
            result = before[4] if same_object or permitted else -13
        return dict(slot=(handle-1) & 127, operation10=result, lock_gap=True,
                    glink_link=before[5] if stable else None, pin_verified=False)

    @classmethod
    def replay_rx_withdrawal(cls, selected, invoked, *, online, override, pin, raw,
                             tables=None, **work):
        """Child identity includes the probe generation. GPIO fallback is not a sample."""
        for key in (selected, invoked):
            if (type(key) is not tuple or len(key) != 2
                    or any(type(v) is not int or not 0 < v < 2**64 for v in key)):
                raise ValueError('invalid RX child')
        if ((pin is not None and type(pin) is not int) or type(raw) is not int
                or not -2**31 <= raw < 2**31
                or any(type(x) is not bool for x in (online, override))):
            raise ValueError('invalid RX dispatch')
        valid = pin is not None and 0 <= pin < 512
        level = raw if valid else 0
        row = cls.replay_connection_samples(samples=((0, level),), **work)
        # Require snapshots at support check, function selection and invocation.
        if tables is not None and (type(tables) is not tuple or len(tables) != 3
                or any(type(t) is not tuple or len(t) != 3
                       or any(type(v) is not int or not 0 < v < 2**64 for v in t[:2])
                       or type(t[2]) is not bool for t in tables)):
            raise ValueError('invalid RX table observations')
        protected = tables is not None and len(set(tables)) == 1 and tables[0][2]
        withdrawn = (selected == invoked and online and not override and row['withdrawn']
                     and protected)
        return dict(row, withdrawn=withdrawn, table_protected=protected,
                    sample_fault=not valid or row['sample_fault'],
                    drained=valid and withdrawn and row['drained'])

    @classmethod
    def replay_usb_tls(cls, events, **owner):
        """Require per-worker TLS installation, loop return, destruction and join in order."""
        if type(events) is not tuple or len(events) > 256:
            raise ValueError('invalid worker history')
        phases, history = {}, []
        for event in events:
            if (type(event) is tuple and len(event) >= 2
                    and event[0] in ('wait', 'wake', 'pop', 'finish')
                    and (type(event[1]) is not int or event[1] not in phases)):
                raise ValueError('missing TLS setup result')
            if type(event) is tuple and len(event) == 2 and event[0] in (
                    'tls_set', 'tls_fail', 'tls_destroy', 'exit', 'join', 'cancel_request'):
                action, tid = event
                if type(tid) is not int or tid not in owner['workers']:
                    raise ValueError('unknown worker')
                state = phases.get(tid)
                if action in ('tls_set', 'tls_fail') and state is None:
                    phases[tid] = action
                    continue
                if action == 'cancel_request':
                    continue
                if action == 'tls_destroy' and state == 'returned':
                    phases[tid] = 'clean'
                    continue
                if action in ('tls_set', 'tls_fail', 'tls_destroy'):
                    raise ValueError('invalid TLS sequence')
                if action == 'exit' and state == 'tls_set':
                    phases[tid] = 'returned'
                if action == 'join':
                    phases[tid] = 'joined' if state == 'clean' else 'unconfirmed'
            history.append(event)
        row = cls.replay_usb_owner(tuple(history), **owner)
        pending = tuple(t for t in owner['workers'] if phases.get(t) != 'joined')
        ready = row['owner_retirable'] and not pending
        return dict(row, tls_pending=pending, owner_retirable=ready, handoff_ready=ready)

    @classmethod
    def replay_lookup_release(cls, events, **device):
        """Separate inline return from the topic counter and embedded device puts."""
        if type(events) is not tuple:
            raise ValueError('invalid lookup history')
        retained, subscriptions, readers = {}, {}, {}
        forwarded = {}
        waits = []
        for event in events:
            if type(event) is tuple and len(event) in (3, 4):
                action, name, owner = event[:3]
                # Optional source and recipient (module ID, load generation).
                route = event[3:]
                if route and (action not in ('forward', 'indirect_put')
                        or type(route[0]) is not tuple or len(route[0]) != 2
                        or any(type(k) is not tuple or len(k) != 2 or
                               any(type(v) is not int or v <= 0 for v in k) for k in route[0])):
                    raise ValueError('invalid transfer endpoints')
                if (name not in ('common', 'vooc') or type(owner) is not tuple or len(owner) != 2
                        or any(type(x) is not int or not 0 < x < 2**64 for x in owner)):
                    raise ValueError('invalid topic reference')
                if action == 'inline' and name not in retained:
                    retained[name] = (owner, 'running')
                    waits.append((action, name))
                elif (action == 'subscribe' and retained.get(name) == (owner, 'running')
                      and name not in subscriptions and name not in readers):
                    subscriptions[name] = owner
                elif action in ('notify_up', 'notify_down') and subscriptions.get(name) == owner:
                    if name in readers or retained.get(name, (None,))[0] != owner:
                        raise ValueError('invalid private topic read')
                    readers[name] = owner
                elif action == 'notify_return' and readers.get(name) == owner:
                    del readers[name]
                elif action in ('indirect_put', 'drop_count', 'put_device') and name in readers:
                    raise ValueError('topic still in use')
                elif action == 'unsubscribe' and subscriptions.get(name) == owner:
                    del subscriptions[name]
                elif action == 'forward' and retained.get(name) == (owner, 'returned'):
                    if name in forwarded:
                        raise ValueError('duplicate private topic transfer')
                    forwarded[name] = (owner, route)
                elif action == 'indirect_put' and forwarded.get(name) == (owner, route):
                    del forwarded[name]
                    del retained[name]
                elif (action == 'drop_count' and retained.get(name) == (owner, 'returned')
                      and name not in forwarded):
                    retained[name] = (owner, 'count_dropped')
                elif action == 'put_device' and retained.get(name) == (owner, 'count_dropped'):
                    del retained[name]
                else:
                    raise ValueError('invalid reference return')
            else:
                if type(event) is tuple and len(event) == 2:
                    action, name = event
                    if action == 'inline':
                        raise ValueError('missing topic owner')
                    if action == 'return' and name in retained:
                        retained[name] = (retained[name][0], 'returned')
                waits.append(event)
        row = cls.replay_topic_cancel(tuple(waits), **device)
        return dict(row, held_topics=tuple(sorted(retained)), device_put_verified=False,
                    forwarded_topics=tuple(sorted(forwarded)),
                    held_subscriptions=tuple(sorted(subscriptions)),
                    active_readers=tuple(sorted(readers)),
                    unbind_ready=row['unbind_ready'] and not retained and not subscriptions and not readers)

    @classmethod
    def replay_launch_image(cls, image, *, config_objects, **context):
        """Inspect an injected ELF32 file, bounding each observed mapping to one page."""
        if (type(image) is not bytes or len(image) < 52 or image[:7] != b'\x7fELF\x01\x01\x01'
                or struct.unpack_from('<HH', image, 40) != (52, 32)
                or type(config_objects) is not tuple or len(config_objects) != 4
                or any(type(key) is not tuple or len(key) != 2 or
                       any(type(v) is not int or not 0 < v < 2**32 for v in key)
                       for key in config_objects)):
            raise ValueError('invalid launch image or configuration observations')
        kind, = struct.unpack_from('<H', image, 16)
        entry, offset = struct.unpack_from('<II', image, 24)
        count, = struct.unpack_from('<H', image, 44)
        if count and (offset < 52 or offset + count * 32 > min(len(image), 4096)):
            raise ValueError('program headers outside initial mapping')
        tags = None
        for i in range(count):
            start = offset + 32*i
            segment, base = struct.unpack_from('<II', image, start)
            if segment != 2:
                continue
            size, = struct.unpack_from('<I', image, start+16)
            if (tags is not None or size % 8 or base + size > len(image)):
                raise ValueError('ambiguous or truncated dynamic segment')
            tags = tuple(struct.unpack_from('<I', image, pos)[0]
                         for pos in range(base, base + min(size, 4096), 8))
        row = cls.replay_launch_route(elf_type=kind, dynamic_tags=tags, **context)
        same = len(set(config_objects)) == 1
        matches = same and (row['provider'] != 'elf' or not row['from_stack']
                            or entry == context['value'])
        return dict(row, same_configuration=same, elf_entry=entry, mapped_dynamic=tags is not None,
                    provider_matched=matches and row['provider_matched'],
                    source_matches=matches and row['source_matches'],
                    candidate_elr=row['candidate_elr'] if matches else None)

    @classmethod
    def replay_launch_route(cls, *, samples, fd, elf_type, dynamic_tags, **context):
        """Inject decoded ELF metadata. None means no dynamic table, () a missing terminator."""
        if (type(samples) is not tuple or len(samples) != 4
                or any(type(x) is not int or not 0 <= x < 2**32 for x in samples)
                or type(fd) is not int or not -2**31 <= fd < 2**31
                or type(elf_type) is not int or not 0 <= elf_type < 2**16
                or dynamic_tags is not None and (type(dynamic_tags) is not tuple or
                    any(type(x) is not int or not 0 <= x < 2**32 for x in dynamic_tags))):
            raise ValueError('invalid launch metadata')
        stable = len({x & 128 for x in samples}) == 1
        provider = 'unknown'
        if fd > 0:
            if elf_type != 2:
                provider = 'loader'
            elif dynamic_tags is None:
                provider = 'elf'
            else:
                for tag in dynamic_tags:
                    if tag in (0, 1):
                        provider = 'loader' if tag else 'elf'
                        break
        row = cls.replay_entry_provider(config=samples[-1], provider=provider, **context)
        return dict(row, provider=provider, bit_stable=stable,
                    provider_matched=stable and row['provider_matched'],
                    source_matches=stable and row['source_matches'],
                    candidate_elr=row['candidate_elr'] if stable else None)

    @classmethod
    def replay_entry_provider(cls, *, provider, value, success, **context):
        """Compare a host-observed provider output with both saved copies."""
        if (provider not in ('elf', 'loader', 'unknown') or type(value) is not int
                or not 0 <= value < 2**32 or type(success) is not bool):
            raise ValueError('invalid entry evidence')
        produced = success and provider != 'unknown' and value == context['stack72']
        row = cls.replay_saved_entry(produced=produced, **context)
        return dict(row, provider_matched=row['from_stack'] and produced and row['source_matches'],
                    runtime_provider_verified=False)

    @classmethod
    def replay_context_readers(cls, events, *, identity, **context):
        """Injected references belong to one identity, even across free-list reuse."""
        if type(events) is not tuple:
            raise ValueError('invalid context history')
        active = set()
        seen = set()
        revoked = False
        for event in events:
            if event == 'revoke' and not revoked:
                revoked = True
                continue
            if (type(event) is not tuple or len(event) != 3 or type(event[1]) is not int
                    or event[1] != identity or type(event[2]) is not int or event[2] <= 0):
                raise ValueError('invalid reader token')
            action, _, token = event
            if action == 'get' and not revoked and token not in seen:
                active.add(token)
                seen.add(token)
            elif action == 'put' and token in active:
                active.remove(token)
            else:
                raise ValueError('invalid reader transition')
        row = cls.replay_context_return(identity=identity, readers=len(active), **context)
        return dict(row, outstanding=tuple(sorted(active)),
                    reuse_ready=revoked and not active and row['recycled'])

    @classmethod
    def replay_error_recycle(cls, events, *, status, observed, **context):
        """An old reader present at free-list publication cannot be repaired retroactively."""
        if (type(status) is not int or not -2**31 <= status < 2**31 or status == 0
                or type(events) is not tuple or events.count('publish') != 1
                or type(observed) is not int or not 0 <= observed < 2**31):
            raise ValueError('invalid error recycle')
        i = events.index('publish')
        before = cls.replay_context_readers(events[:i], **context)
        if not before['recycled']:
            raise ValueError('context not eligible for publication')
        after = cls.replay_context_readers(events[:i] + events[i+1:], **context)
        return dict(after, exposed_at_publish=before['old_readers_exposed'],
                    reuse_ready=before['reuse_ready'] and after['reuse_ready']
                    and observed == before['identity'])

    @classmethod
    def replay_free_list(cls, events, *, allocator_lock, recycler_lock, **context):
        """Separate free-list visibility from external readers of the old identity."""
        if (type(events) is not tuple or any(type(x) is not int or not 0 <= x < 2**32
                                            for x in (allocator_lock, recycler_lock))
                or any(events.count(x) != 1 for x in ('publish', 'cleanup', 'unlock', 'allocate'))):
            raise ValueError('invalid list trace')
        publish, cleanup, unlock, allocate = (events.index(x) for x in
                                              ('publish', 'cleanup', 'unlock', 'allocate'))
        if not publish < cleanup or allocate < publish:
            raise ValueError('invalid list ordering')
        row = cls.replay_error_recycle(tuple(e for e in events if e not in
                                       ('cleanup', 'unlock', 'allocate')), **context)
        same = allocator_lock == recycler_lock == 0xfe011164
        protected = same and cleanup < unlock < allocate
        return dict(row, common_lock=same, cleanup_protected=protected,
                    reuse_ready=protected and row['reuse_ready'])

    @staticmethod
    def replay_context_return(*, flags, refs, identity, readers):
        """b3+6300 checks bit 2 and +104 before invalidating the old identity."""
        if (any(type(x) is not int or not 0 <= x < 2**32 for x in (flags, refs, identity, readers))
                or identity >= 2**31):
            raise ValueError('invalid context return')
        recycled = bool(flags & 4) and refs == 1
        return dict(recycled=recycled, refs=0 if recycled else refs,
                    identity=(identity+128) & 0x7fffffff if recycled else identity,
                    old_readers_exposed=recycled and readers > 0,
                    reference_drain_verified=False, release_allowed=False)

    @staticmethod
    def replay_reply_stop(events):
        """A running work item can have another invocation pending on system_wq."""
        if type(events) is not tuple:
            raise ValueError('invalid reply history')
        sources = ('event', 'check_ldo_on', 'check_event')
        pending, running = {}, {}
        stopped = set()
        detached = False
        generation = 1
        delivered = stale = 0
        for event in events:
            if event == 'stop' and len(stopped) < len(sources):
                stopped.update(sources)
            elif event == 'replace' and not detached:
                generation += 1
            elif event == 'detach' and not detached:
                detached = True
            elif type(event) is tuple and len(event) == 2 and event[1] in sources:
                action, source = event
                if action == 'stop' and source not in stopped:
                    stopped.add(source)
                elif action == 'queue' and source not in stopped and source not in pending:
                    pending[source] = running.get(source, generation)
                elif action == 'load' and source in pending and source not in running and not detached:
                    running[source] = pending.pop(source)
                elif action == 'cancel' and source in pending:
                    del pending[source]
                elif action == 'return' and source in running:
                    origin = running.pop(source)
                    if detached or origin != generation or source in stopped:
                        stale += 1
                    else:
                        delivered += 1
                else:
                    raise ValueError('invalid reply work transition')
            else:
                raise ValueError('unknown reply source')
        active = tuple(sorted(pending.keys() | running.keys()))
        return dict(active=active, pending=tuple(sorted(pending)), running=tuple(sorted(running)),
                    delivered=delivered, stale=stale, open_sources=tuple(sorted(set(sources)-stopped)),
                    drained=len(stopped) == len(sources) and detached and not active,
                    device_stop_verified=False, release_allowed=False)

    @classmethod
    def replay_connection_samples(cls, initial, samples, *, registration, events):
        """GPIO stability terminates the observed retry loop, independent of wait status."""
        if (type(initial) is not bool or type(samples) is not tuple
                or type(registration) is not tuple or len(registration) != 2 or
                any(type(x) is not int or not 0 <= x < 2**64 for x in registration)):
            raise ValueError('invalid connection sample history')
        previous, stable, fault = initial, False, False
        for sample in samples:
            if (stable or type(sample) is not tuple or len(sample) != 2
                    or type(sample[0]) is not int or sample[0] < 0
                    or type(sample[1]) is not int or not -2**31 <= sample[1] < 2**31):
                raise ValueError('invalid GPIO resample')
            raw = sample[1]
            fault |= raw not in (0, 1)
            current = raw != 0
            stable, previous = current == previous, current
        if type(events) is not tuple or events.count('connect') != 1:
            raise ValueError('missing connection work')
        row = cls.replay_connection_stop(events)
        withdrawn = registration == (0, 0)
        return dict(row, stable=stable, sampled_level=previous, sample_fault=fault,
                    withdrawn=withdrawn, drained=row['drained'] and withdrawn and stable and not fault)

    @classmethod
    def replay_connection_stop(cls, events):
        """An admitted connection check can rearm LDO after the IC goes offline."""
        if type(events) is not tuple:
            raise ValueError('invalid connection trace')
        stopped = offline = running = False
        replies = []
        for event in events:
            if event == 'connect' and not (running or stopped or offline):
                running = True
            elif event == 'stop_connect' and not stopped:
                stopped = True
            elif event == 'offline' and not offline:
                offline = True
            elif event == 'connect_return' and running:
                running = False
            elif event == 'rearm_ldo' and running:
                replies.append(('queue', 'check_ldo_on'))
            else:
                replies.append(event)
        row = cls.replay_reply_stop(tuple(replies))
        return dict(row, connecting=running, online=not offline,
                    drained=stopped and offline and not running and row['drained'])

    @classmethod
    def replay_root_restart(cls, events, *, root_entry, call_pc, target, **sample):
        """Translate observed execution addresses by a single page-aligned slide."""
        if any(type(v) is not int or not 0 <= v < 2**32 for v in (root_entry, call_pc, target)):
            raise ValueError('invalid root addresses')
        slide = root_entry - 0xf0100008
        consistent = (root_entry >= 8 and slide % 4096 == 0 and call_pc == 0xf0100060 + slide
                      and target == 0xf0180274 + slide)
        row = cls.replay_warm_target(events, target=target-slide if consistent else 0, **sample)
        # A matching code displacement does not relocate the absolute ring addresses.
        ready = row['restart_ready'] and slide == 0
        return dict(row, slide=slide, consistent_mapping=consistent, relocation_verified=False,
                    restart_ready=ready, candidate_spans=row['candidate_spans'] if ready else ())

    @classmethod
    def replay_warm_target(cls, events, *, target, observed_epoch, **sample):
        """A computed branch is host evidence only for the observed epoch."""
        if any(type(x) is not int or not 0 <= x < 2**32 for x in (target, observed_epoch)):
            raise ValueError('invalid restart target')
        row = cls.replay_warm_restart(events, **sample)
        matched = target == 0xf0180274 and observed_epoch == sample['epoch']
        return dict(row, entry_matched=matched, restart_ready=matched and row['restart_ready'],
                    candidate_spans=row['candidate_spans'] if matched else ())

    @classmethod
    def replay_warm_restart(cls, events, **sample):
        """Do not infer the warm entry or pre-clear quiescence from a final snapshot."""
        stages = ('stop', 'drain', 'clear_entry', 'clear_done', 'rebuild')
        if type(events) is not tuple or events != stages[:len(events)]:
            raise ValueError('invalid warm restart ordering')
        row = cls.replay_ring_restart(**sample)
        ready = events == stages and row['restart_ready']
        return dict(row, warm_entry_verified=False, restart_ready=ready,
                    candidate_spans=row['candidate_spans'] if ready else ())

    @classmethod
    def replay_ring_restart(cls, *, epoch, cleared_until, initialized, old_readers, **sample):
        """Aligned clear progress and completed descriptor count are host observations."""
        if (any(type(x) is not int for x in (epoch, cleared_until, initialized, old_readers))
                or not 0 < epoch < 2**32 or not 0xf040d880 <= cleared_until <= 0xf0e9d400
                or cleared_until % 32 or not 0 <= initialized <= 3 or old_readers < 0
                or initialized and cleared_until != 0xf0e9d400):
            raise ValueError('invalid ring restart')
        row = cls.replay_ring_snapshot(**sample)
        table, base, capacity, revision = sample['snapshots'][0]
        descriptors = 0xf040d880 <= table and table + 144 <= cleared_until
        payload = 0xf040d880 <= base and base + capacity <= cleared_until
        separate = table + 144 <= base or base + capacity <= table
        ready = (initialized == 3 and not old_readers and revision == epoch
                 and descriptors and payload and separate and row['stable'] and not row['directory_conflict'])
        return dict(row, descriptor_cleared=descriptors, payload_cleared=payload,
                    restart_ready=ready, candidate_spans=row['candidate_spans'] if ready else ())

    @classmethod
    def replay_usb_handle_move(cls, events, *, initial, moved, cleared, waits, **owner):
        """Check transfer to a new thread vector. Rows are (slot, handle,
        epoch). The old slot must be cleared before its destructor runs.
        A poll or callback return is not a wait on a particular thread.
        """
        row = cls.replay_usb_owner(events, **owner)
        workers = owner['workers']
        if (any(type(a) is not tuple or len(a) > 256 for a in (initial, moved, waits))
                or type(cleared) is not tuple or any(type(v) is not int for v in cleared)
                or len(initial) != len(workers)
                or any(type(k) is not tuple or len(k) != 3
                       or any(type(n) is not int or not 0 < n < 2**64 for n in k)
                       or k[0] % 8 for k in initial + moved + waits)):
            raise ValueError('invalid thread vector')
        slots = {k[0] for k in initial + moved}
        exact = (len(slots) == 2*len(workers) and tuple(k[1] for k in initial) == workers
                 and cleared == tuple(k[0] for k in initial)
                 and tuple(k[1:] for k in initial) == tuple(k[1:] for k in moved)
                 and len(waits) == len(moved) and set(waits) == set(moved))
        ready = exact and row['owner_retirable']
        return dict(row, handles_accounted=exact, owner_retirable=ready, handoff_ready=ready)

    @classmethod
    def replay_usb_owner(cls, events, *, workers, frame, stack, captures):
        """Worker capture tuples contain thread ID, borrowed queue and handler vector."""
        if (type(events) is not tuple or type(captures) is not tuple or type(workers) is not tuple
                or any(type(tid) is not int for tid in workers)
                or any(type(x) is not int or not 0 < x < 2**64 or x % 16 for x in (frame, stack))
                or frame <= 0xf0 or stack + 0x68 >= frame - 0xf0
                or any(type(c) is not tuple or len(c) != 3 or
                       any(type(x) is not int or x <= 0 for x in c) for c in captures)):
            raise ValueError('invalid USB owner')
        match = (len(captures) == len(workers) and set(captures) ==
                 {(tid, frame - 0xf0, stack + 0x68) for tid in workers})
        # Listener destruction at +32/+40 is independent of thread retirement.
        history = tuple(e for e in events if e != 'destroy_listener')
        row = cls.replay_usb_workers(history, workers=workers)
        return dict(row, capture_matches=match,
                    owner_retirable=match and row['handoff_ready'],
                    handoff_ready=match and row['handoff_ready'])

    @classmethod
    def replay_usb_workers(cls, events, *, workers):
        """Bounded traces keep actual FIFO/dependency handling in replay_usb_listener.

        A wake selects one waiter. Its next observation can still be an empty
        queue. Exit and join are host observations, never implied by stop.
        """
        if (type(events) is not tuple or len(events) > 256 or type(workers) is not tuple
                or not workers or any(type(w) is not int or w <= 0 for w in workers)
                or len(set(workers)) != len(workers)):
            raise ValueError('invalid worker trace')
        states = dict.fromkeys(workers, 'awake')
        history = []
        row = cls.replay_usb_listener((), threaded=True)
        empty_wakes = 0
        for event in events:
            if event == 'stop' or (type(event) is tuple and event and event[0] in ('enter', 'add', 'return')):
                history.append(event)
            elif (type(event) is tuple and len(event) in (2, 3)
                  and type(event[1]) is int and event[1] in states):
                action, worker = event[:2]
                state = states[worker]
                if len(event) == 3:
                    key = event[2]
                    if type(key) is not int:
                        raise ValueError('invalid worker key')
                    if action == 'pop' and state == 'awake':
                        states[worker] = key
                    elif action == 'finish' and state == key:
                        states[worker] = 'awake'
                    else:
                        raise ValueError('invalid handler ownership')
                    history.append((action, key))
                elif action == 'wait' and state == 'awake' and not row['ready']:
                    states[worker] = 'waiting'
                    continue
                elif action == 'wake' and state == 'waiting':
                    states[worker] = 'awake'
                    empty_wakes += int(not row['ready'])
                    continue
                elif action == 'exit' and state == 'awake' and row['handoff_ready']:
                    states[worker] = 'exited'
                    continue
                elif action == 'join' and state == 'exited':
                    states[worker] = 'joined'
                    continue
                else:
                    raise ValueError('invalid wake or exit')
            else:
                raise ValueError('invalid worker event')
            row = cls.replay_usb_listener(tuple(history), threaded=True)
        pending = tuple(w for w in workers if states[w] != 'joined')
        return dict(row, waiting=tuple(w for w in workers if states[w] == 'waiting'),
                    empty_wakes=empty_wakes, pending_workers=pending,
                    handoff_ready=row['handoff_ready'] and not pending)

    @classmethod
    def replay_usb_listener(cls, events, *, threaded):
        """Both normal live callbacks continue. Stop is an independent host fence."""
        if type(events) is not tuple or type(threaded) is not bool:
            raise ValueError('invalid listener trace')
        stopped = False
        callbacks = 0
        inflight = set()
        queue = []
        for step in events:
            if step == 'stop' and not stopped:
                stopped = True
            elif type(step) is tuple and len(step) in (2, 3):
                if step[0] in ('enter', 'return'):
                    key = step[1]
                    if type(key) is not int or not 0 < key < 2**63:
                        raise ValueError('invalid listener key')
                    if step[0] == 'enter' and len(step) == 2 and not stopped and key not in inflight:
                        inflight.add(key)
                        callbacks += 1
                    elif step[0] == 'return' and key in inflight and (threaded or len(step) == 2):
                        inflight.remove(key)
                        if threaded:
                            queue.append(('add',) + step[1:])
                    else:
                        raise ValueError('invalid listener callback')
                    continue
                if (step[0] == 'add' and not stopped and type(step[1]) is int
                        and step[1] not in inflight):
                    callbacks += 1
                    if not threaded:
                        if len(step) != 2 or type(step[1]) is not int or not 0 < step[1] < 2**63:
                            raise ValueError('invalid direct event')
                        continue
                elif not threaded or step[0] not in ('pop', 'finish'):
                    raise ValueError('invalid listener transition')
                queue.append(step)
            else:
                raise ValueError('invalid listener event')
        row = cls.replay_usb_index(tuple(queue))
        drained = (stopped and not inflight and not row['indexed'] and not row['ready']
                   and not row['active'] and not row['blocked'])
        return dict(row, drained=drained, callbacks=callbacks, inflight=tuple(sorted(inflight)),
                    callback_exit=False,
                    handoff_ready=drained and not row['resync'], join_verified=False)

    @classmethod
    def replay_dual_unbind(cls, events, *, common, vooc, allocation, registered):
        """Model two topic waits including the off-list interval after mutex unlock."""
        if type(events) is not tuple:
            raise ValueError('invalid waiter history')
        states = {}
        transitions = {'lookup': ('inline', 'inline'), 'inline': ('return', 'done'),
                       'queued': ('match', 'local'), 'local': ('call', 'running'),
                       'running': ('return', 'returned'), 'returned': ('free', 'done')}
        stopped = False
        for step in events:
            if step == 'stop' and not stopped:
                stopped = True
                continue
            if type(step) is not tuple or len(step) != 2 or step[1] not in ('common', 'vooc'):
                raise ValueError('invalid waiter event')
            action, topic = step
            if action in ('wait', 'lookup') and not stopped and topic not in states:
                states[topic] = 'queued' if action == 'wait' else 'lookup'
                continue
            state = states.get(topic)
            # A pre-stop lookup may miss and publish its wait record after stop.
            if state == 'lookup' and action in ('miss', 'alloc_failed'):
                states[topic] = 'queued' if action == 'miss' else 'done'
                continue
            if state not in transitions or action != transitions[state][0]:
                raise ValueError('invalid waiter order')
            states[topic] = transitions[state][1]
        pending = tuple(k for k, v in states.items() if v != 'done')
        row = cls.replay_dual_device(common, vooc, allocation=allocation, registered=registered,
                                     pending_topics=pending)
        return dict(row, global_waiters=tuple(k for k in pending if states[k] == 'queued'),
                    direct_waiters=tuple(k for k in pending if states[k] in ('lookup', 'inline')),
                    unbind_ready=stopped and row['owner_quiescent'])

    @classmethod
    def replay_operation2(cls, *, source, target, same_object, record, flags, copy_ok):
        """Separate scheduler continuation +256 from saved ELR +64 on the copy path."""
        row = cls.replay_context_slot(source, target, same_object=same_object, record=record,
                                      flags=flags, copy_ok=copy_ok)
        initialized = row['profile_gate'] and copy_ok and flags not in (0, 4)
        return dict(row, continuation=0xfe0018c4 if initialized else None,
                    saved_elr=int.from_bytes(record[16:20], 'little') if initialized and flags & 128 else None,
                    execution_verified=False)

    @classmethod
    def replay_notice_consumer(cls, *, lookup_status, mapped, handler_status, **cleanup):
        """Trap 103 operation 5 may consume an older record. No observed acknowledgement."""
        row = cls.replay_deferred_cleanup(**cleanup)
        if any(value is not None and (type(value) is not int or not -2**31 <= value < 2**31)
               for value in (lookup_status, mapped, handler_status)):
            raise ValueError('invalid notice result')
        consumed = row['notice'] is not None
        if ((lookup_status is not None) != consumed or (mapped is not None) != (lookup_status == 0)
                or (handler_status is not None) != (mapped is not None and mapped != -1)):
            raise ValueError('inconsistent notice route')
        result = 4 if lookup_status else -1 if mapped == -1 else handler_status
        # At +28348 the next receive is unconditional. A repeated PID is
        # insufficient to correlate a later method 39/40 call with this item.
        return dict(row, consumed_pid=row['notice'][1] if consumed else None,
                    consumer_result=result, unresolved_failure=consumed and result != 0,
                    retry_verified=False, ack_verified=False)

    @staticmethod
    def replay_process_method(method, client, arg3, arg4):
        """b9+2e544 normalizes QDI arguments for +2836c. Internal method 40 bypasses it."""
        if (type(method) is not int or method not in (39, 40)
                or any(type(v) is not int or not 0 <= v < 2**32 for v in (client, arg3, arg4))):
            raise ValueError('invalid process method')
        asid, code = (-1, arg3) if method == 39 else (arg3, arg4)
        return dict(client=client, asid=asid, exit_code=code,
                    arguments=(client, code, asid, method), retry_id=None,
                    request_identity_verified=False, release_allowed=False)

    @classmethod
    def replay_client_mapping(cls, method, client, arg3, arg4, *, group, special, before, after):
        """Host snapshots contain (object, generation, group +1988, client +16)."""
        row = cls.replay_process_method(method, client, arg3, arg4)
        if (type(special) is not int or not 0 <= special < 2**31
                or (method == 39 and group is not None)
                or (method == 40 and (type(group) is not int or not -2**31 <= group < 2**31))):
            raise ValueError('invalid client mapping')
        for records in (before, after):
            if (type(records) is not tuple or any(type(r) is not tuple or len(r) != 4
                    or any(type(x) is not int or not 0 <= x < 2**32 for x in r)
                    or not r[0] or not r[1] for r in records)):
                raise ValueError('invalid process list')
        if group is None:
            mapped = client
        elif group == special:
            mapped = 3
        else:
            hits = [r[3] for r in before if r[2] == group]
            mapped = hits[0] if group >= 0 and len(hits) == 1 else None
        owners = [r for r in after if r[3] == mapped]
        stable = (mapped not in (None, 3, 0xffffffff) and len(owners) == 1
                  and before == after and (group is None or owners[0][2] == group))
        return dict(row, mapped=mapped, stable_owner=owners[0][:2] if stable else None,
                    same_client=stable and client == mapped)

    @staticmethod
    def replay_notice_retries(attempts):
        """Only host correlation can pair method 39/40 results with earlier failures.

        Each item contains method, PID, injected notice ID (or None), and status.
        A successful retry still does not establish a device acknowledgement.
        """
        if type(attempts) is not tuple:
            raise ValueError('invalid notice history')
        failed = set()
        untracked = paired = 0
        for item in attempts:
            if type(item) is not tuple or len(item) != 4:
                raise ValueError('invalid attempt')
            method, pid, token, status = item
            if (type(method) is not int or method not in (39, 40)
                    or type(pid) is not int or not 0 <= pid < 2**31
                    or token is not None and (type(token) is not int or not 0 < token < 2**64)
                    or type(status) is not int or not -2**31 <= status < 2**31):
                raise ValueError('invalid notice fields')
            key = method, pid, token
            if token is None:
                untracked += int(status != 0)
            elif status:
                failed.add(key)
            elif key in failed:
                failed.remove(key)
                paired += 1
        return dict(unresolved=len(failed)+untracked, paired=paired, retry_verified=False,
                    ack_verified=False, release_allowed=False)

    @classmethod
    def replay_successor_publication(cls, *, before, after, **chain):
        """Require stable +96, matching probe epoch and a published successor."""
        for snapshot in (before, after):
            if (type(snapshot) is not tuple or len(snapshot) != 3
                    or any(type(x) is not int or not 0 < x < 2**32 for x in snapshot[:2])
                    or type(snapshot[2]) is not bool):
                raise ValueError('invalid successor publication')
        row = cls.replay_context_chain(**chain)
        if row['fallback'] and (before != after or not before[2] or before[0] != row['chosen_context']):
            raise ValueError('unpublished or replaced successor')
        return row

    @staticmethod
    def replay_cep_reset(events):
        """Inject the origin of each completion, unavailable on the actual wire.

        The shared completion can wake a different sender after a reset.
        Model the wake separately from host acceptance of a matching token.
        """
        if type(events) is not tuple:
            raise ValueError('invalid completion history')
        credits, issued, stale, accepted = deque(), set(), [], []
        current = dropped = 0
        waiting = False
        for event in events:
            if (type(event) is not tuple or len(event) != 2 or type(event[1]) is not int
                    or not 0 < event[1] < 2**64):
                raise ValueError('invalid completion event')
            action, token = event
            if action == 'reset' and token > current and not waiting:
                current = token
                issued.add(token)
                dropped += len(credits)
                credits.clear()
                waiting = True
            elif action == 'complete' and token in issued:
                credits.append(token)
            elif action == 'consume' and token == current and waiting and credits:
                origin = credits.popleft()
                if origin == current:
                    accepted.append(current)
                    waiting = False
                else:
                    stale.append((origin, current))
            elif action == 'timeout' and token == current and waiting and not credits:
                waiting = False
            else:
                raise ValueError('invalid completion transition')
        return dict(dropped=dropped, stale_wakes=tuple(stale), accepted=tuple(accepted),
                    waiting=waiting, credits=len(credits), wire_generation_verified=False, release_allowed=False)

    @staticmethod
    def directory_overlap(writes):
        # Synthetic absolute byte ranges after relocation. Include partial
        # writes to both pointers, selectors, descriptors and copy records.
        regions = ((0xf03d61c8, 4), (0xf0103600, 4), (0xf03d8f68, 4), (0xf03d8f7c, 2),
                   (0xf03d99c0, 0x26b3c - 0x269c0))
        if type(writes) is not tuple:
            raise ValueError('invalid directory write trace')
        touched = False
        for span in writes:
            if (type(span) is not tuple or len(span) != 2 or any(type(x) is not int for x in span)
                    or span[0] < 0 or span[1] <= 0 or sum(span) > 2**32):
                raise ValueError('invalid relocated write')
            touched |= any(span[0] < base + size and base < sum(span) for base, size in regions)
        return touched

    @classmethod
    def replay_ring_snapshot(cls, *, index, snapshots, cursor, length):
        """Inject descriptor table, payload base, size and revision at load, lock and unlock."""
        if (type(index) is not int or not 0 <= index < 3 or type(snapshots) is not tuple
                or len(snapshots) != 3):
            raise ValueError('invalid ring trace')
        for row in snapshots:
            if (type(row) is not tuple or len(row) != 4
                    or any(type(x) is not int or not 0 < x < 2**32 for x in row)
                    or row[0] + 3*48 > 2**32 or row[1] + row[2] > 2**32):
                raise ValueError('invalid ring descriptor')
        table, base, size, _ = snapshots[0]
        spans = cls.ring_copy_spans(base, size, cursor, length)
        locks = tuple(s[0] + index*48 + 16 for s in snapshots[1:])
        stable = snapshots[0] == snapshots[1] == snapshots[2]
        # Cursor writes can overlap a directory even if the payload itself
        # misses it. Quarantine the whole ring, including header and padding.
        conflict = any(cls.directory_overlap(((t, 3*48), (b, n))) for t, b, n, _ in snapshots)
        return dict(stable=stable, lock_addresses=locks, descriptor=table + index*48,
                    directory_conflict=conflict, candidate_spans=spans if stable and not conflict else (),
                    relocation_verified=False, release_allowed=False)

    @classmethod
    def replay_usb_reads(cls, caller, before, events):
        """Translate uevent_kernel_recv lengths and callback returns to listener transitions."""
        if type(events) is not tuple:
            raise ValueError('invalid USB read history')
        trace = []
        for entry in events:
            if type(entry) is tuple and len(entry) == 3 and entry[0] == 'recv':
                _, length, callback = entry
                if type(length) is not int or not -2**31 <= length < 2**31:
                    raise ValueError('invalid receive result')
                if 0 < length < 8192:
                    if type(callback) is not int or not 0 <= callback < 2**32:
                        raise ValueError('missing USB callback')
                    trace.append('continue' if callback else 'stop')
                elif callback is not None:
                    raise ValueError('unexpected USB callback')
                else:
                    trace.append('discard' if length >= 8192 else 'empty')
            elif type(entry) is tuple and len(entry) == 2:
                trace.append(entry)
            else:
                raise ValueError('invalid USB event')
        row = cls.replay_usb_scan_wait(caller, before, tuple(trace))
        return dict(row, callback_exit='stop' in trace, discarded=trace.count('discard'))

    @classmethod
    def replay_dual_device(cls, common, vooc, *, allocation, registered, pending_topics):
        """Host fence for one probe allocation, including callbacks queued before subscribe."""
        if (any(type(key) is not tuple or len(key) != 2 or
                any(type(x) is not int or not 0 < x < 2**64 for x in key)
                for key in (allocation, registered)) or type(pending_topics) is not tuple
                or any(name not in ('common', 'vooc') for name in pending_topics)
                or len(set(pending_topics)) != len(pending_topics)):
            raise ValueError('invalid dual device binding')
        topics = tuple(cls.replay_mms_retire(trace) for trace in (common, vooc))
        same = allocation == registered  # private address and probe generation
        return dict(same_owner=same, pending_topics=pending_topics,
                    owner_quiescent=same and not pending_topics and all(t['retirement_ready'] for t in topics),
                    device_release_verified=False, release_allowed=False)

    @staticmethod
    def replay_first_dispatch(*, new, current):
        """Operation 2 normal priority branch, before any later scheduler decision.

        Each injected record contains object identity, priority, trace word and PC.
        """
        for record in (new, current):
            if (type(record) is not tuple or len(record) != 4
                    or any(type(x) is not int or not 0 <= x < 2**32 for x in record)
                    or not record[0] or record[1] > 255 or not record[3]):
                raise ValueError('invalid dispatch record')
        if new[0] == current[0]:
            raise ValueError('ambiguous dispatch identity')
        selected, other = (new, current) if current[1] > new[1] else (current, new)
        return dict(selected=selected[0], trace_word=selected[2], continuation=selected[3],
                    queued=other[0] if other[1] != 255 else None,
                    execution_verified=False, release_allowed=False)

    @classmethod
    def replay_deferred_cleanup(cls, pid, *, backlog, marked, waiter, priority_pending, **lookup):
        """A type 4 notice may refer to an older object even on a successful enqueue."""
        if (type(pid) is not int or not 0 <= pid < 2**31 or type(marked) is not bool
                or type(backlog) is not tuple):
            raise ValueError('invalid delayed cleanup')
        row = cls.replay_cleanup_target(**lookup)
        appended = row['equality_hook'] and not marked
        # Only the append path calls +2f60. An independent reaper poll
        # would be a separate event, even if a waiter is already registered.
        if type(waiter) is not bool:
            raise ValueError('invalid waiter state')
        notice = cls.replay_retirement_notice(backlog + ((pid,) if appended else ()),
                                               priority_pending=priority_pending, waiter=waiter and appended)
        delivered = appended and not backlog and notice['notice'] is not None
        return dict(row, **notice, appended=appended, current_delivered=delivered)

    @classmethod
    def replay_context_chain(cls, events, queues, *, primary, successor, back_link, **schedule):
        """The +96 fallback is one hop. Never follow a cycle or infer a fatal return."""
        if (type(events) is not tuple or len(events) != 2 or type(events[0]) is not tuple
                or len(events[0]) != 2):
            raise ValueError('invalid fault pair')
        for entry in (primary, successor):
            if (type(entry) is not tuple or len(entry) != 5 or any(type(v) is not int for v in entry)
                    or not 0 < entry[0] < 2**32 or not 0 <= entry[1] <= 0xffff
                    or not 0 <= entry[2] < 2**32 or not 0 <= entry[3] <= 255
                    or not 0 < entry[4] < 2**32):
                raise ValueError('invalid context record')
        fallback = primary[2] == events[0][1] or not primary[1] & 1
        chosen = successor if fallback else primary
        if not chosen[2] or (fallback and (primary[0] == successor[0] or not successor[1] & 1)):
            raise ValueError('no distinct eligible context')
        # Require a matching +56 back-link before using this context's byte.
        if type(back_link) is not int or back_link != chosen[0]:
            raise ValueError('context changed after selection')
        row = cls.replay_paired_schedule(events, queues, context=(chosen[2], chosen[1] & 255,
                                                                chosen[3], chosen[4]), **schedule)
        return dict(row, fallback=fallback, chosen_context=chosen[0], chain_verified=False)

    @staticmethod
    def replay_cep_generations(events):
        """Host tokens isolate the shared +0x14308 wait and overlapping sender clears."""
        if type(events) is not tuple:
            raise ValueError('invalid CEP generations')
        fields = dict.fromkeys(('msg', 'data'), range(0x2f9, 0x301))
        fields['raw_data'] = (*range(0x2f8, 0x300), 0x301)
        owners, senders, waiting = {}, {}, set()
        stale = protected = current = 0
        for step in events:
            if (type(step) is not tuple or len(step) != 2 or type(step[1]) is not int
                    or not 0 < step[1] < 2**64 or type(step[0]) is not str):
                raise ValueError('invalid CEP generation event')
            action, token = step
            if action in fields and token > current:
                current = token
                senders[token] = action
                waiting.add(token)
                owners.update(dict.fromkeys(fields[action], token))
            elif action == 'reply' and token <= current:
                if token == current and token in waiting:
                    waiting.remove(token)
                else:
                    stale += 1
            elif action == 'timeout' and token in waiting:
                waiting.remove(token)
            elif action == 'clear' and token in senders and token not in waiting:
                for offset in fields[senders.pop(token)]:
                    if owners.get(offset) == token:
                        del owners[offset]
                    elif offset in owners:
                        protected += 1
            else:
                raise ValueError('invalid CEP generation transition')
        return dict(owners=owners, waiting=tuple(sorted(waiting)), stale=stale, protected=protected,
                    wire_generation_verified=False, release_allowed=False)

    @staticmethod
    def ring_copy_spans(base, capacity, cursor, length):
        """Payload only at b9+7e640, after header and optional timestamp."""
        if (any(type(n) is not int for n in (base, capacity, cursor, length))
                or capacity not in (1024, 8192) or not 0 < base <= 2**32 - capacity
                or not 0 <= cursor < capacity or not 0 <= length <= capacity):
            raise ValueError('invalid diagnostic buffer')
        first = min(capacity - cursor, length)
        return tuple(span for span in ((base + cursor, first), (base, length - first)) if span[1])

    @classmethod
    def replay_usb_scan_wait(cls, caller, before, events):
        """Separate poll budget from unbudgeted inner reads in the timed listener."""
        row = cls.replay_usb_scan_caller(caller, before=before)
        if type(events) is not tuple:
            raise ValueError('invalid scan wait trace')
        state = 'poll' if row['listen'] else 'done'
        elapsed, budgets = 0, []
        for event in events:
            if state == 'poll' and type(event) is tuple and len(event) == 2:
                now, result = event
                if type(now) is not int or now < elapsed or type(result) is not str:
                    raise ValueError('invalid poll')
                elapsed = now
                if elapsed > row['timeout_argument']:
                    if result != 'expired':
                        raise ValueError('poll after deadline')
                    state = 'done'
                    continue
                budgets.append(row['timeout_argument'] - elapsed)
                if result == 'ready':
                    state = 'read'
                elif result == 'timeout':
                    state = 'done'
                elif result != 'error':
                    raise ValueError('invalid poll result')
            elif state == 'read' and event in ('discard', 'continue', 'stop', 'empty'):
                if event == 'empty':
                    state = 'poll'
                elif event == 'stop':
                    state = 'done'
            else:
                raise ValueError('invalid scan transition')
        return dict(row, state=state, budgets=tuple(budgets), completion_verified=False)

    @staticmethod
    def replay_usb_scan_caller(caller, *, before, after=None):
        """Single bounded follow-up for the flag or remaining-count caller."""
        if (type(caller) is not int or caller not in (0xd9798, 0xda1d8)
                or any(type(v) is not int or not 0 <= v < (2 if caller == 0xd9798 else 2**64)
                       for v in (before, after) if v is not None) or before is None):
            raise ValueError('invalid scan state')
        target = 1 if caller == 0xd9798 else 0
        listen = before != target
        if not listen and after is not None:
            raise ValueError('unexpected follow-up')
        return dict(listen=listen, timeout_argument=10000 if listen else None,
                    satisfied=not listen or after == target, rescan_verified=False, release_allowed=False)

    @classmethod
    def replay_mms_retire(cls, events):
        """Keep subscriber grace separate from ownership of either notify link."""
        if type(events) is not tuple:
            raise ValueError('invalid retirement trace')
        detached = grace = False
        reading, pins, returned, trace = set(), set(), set(), []
        for step in events:
            if step == 'detach' and not detached:
                detached = True
            elif step == 'grace' and detached and not reading and not grace:
                grace = True
            elif type(step) is tuple and len(step) == 2 and type(step[1]) is int:
                action, owner = step
                if action in ('sync', 'async'):
                    if detached:
                        raise ValueError('new selection after detach')
                    reading.add(owner)
                elif action == 'unlock':
                    reading.discard(owner)
                elif action == 'hold' and not detached and owner in reading and owner not in pins:
                    pins.add(owner)
                    continue
                elif action == 'put' and owner in returned and owner in pins:
                    pins.remove(owner)
                    continue
                elif action == 'return':
                    returned.add(owner)
                trace.append(step)
            else:
                raise ValueError('invalid subscriber fence')
        row = cls.replay_mms_nodes(tuple(trace))
        return dict(row, grace=grace, holders=tuple(sorted(pins)), external_refs_verified=False,
                    retirement_ready=grace and row['nodes_drained'] and not pins)

    @classmethod
    def replay_charger_launch(cls, process, handle, *, generations, created, start_status,
                              cleanup_status=None, writes=(), **mapping):
        """Inject directory revisions at selectors 84/79 and trap 103 results."""
        if (type(generations) is not tuple or len(generations) != 2
                or any(type(g) is not int or g < 0 for g in generations)
                or type(created) is not int or not 0 <= created < 2**32
                or (created == 0 and start_status is not None)
                or (created and (type(start_status) is not int or not -2**31 <= start_status < 2**31))):
            raise ValueError('invalid process creation trace')
        row = cls.replay_charger_open(process, handle, **mapping)
        if cleanup_status is not None and (not created or not start_status or type(cleanup_status) is not int
                                           or not -2**31 <= cleanup_status < 2**31):
            raise ValueError('unexpected operation 4 result')
        touched = cls.directory_overlap(writes)
        stable = generations[0] == generations[1] and not touched
        started = bool(created) and start_status == 0
        return dict(row, entry_candidate=row['entry_candidate'] if stable and started else None,
                    process_handle=created if started else None, directory_stable=stable,
                    cleanup_requested=bool(created) and not started, cleanup_status=cleanup_status,
                    cleanup_verified=False, execution_verified=False, directory_touched=touched,
                    release_allowed=False)

    @classmethod
    def replay_paired_schedule(cls, events, queues, *, priority, outgoing, context=None):
        """One fault pair with a supplied competing ready list at selection."""
        paired = cls.replay_fault_observer(events)
        if len(events) != 2 or tuple(e[0] for e in events) != ('fault', 'register'):
            raise ValueError('expected one fault delivery')
        _, receiver, observer = paired['deliveries'][0]
        ready = cls.enqueue_candidate(queues, observer, priority, 0xfe0018c4)
        context_linked = False
        if context is not None:
            # Inject the object returned by b3+fe8, context byte +140,
            # object priority +36 and its saved continuation, in that order.
            if (type(context) is not tuple or len(context) != 4
                    or any(type(x) is not int for x in context)
                    or not 0 < context[0] < 2**32 or context[0] in (observer, receiver)
                    or not 0 <= context[1] <= 255 or not 0 <= context[2] <= 255
                    or not 0 < context[3] < 2**32):
                raise ValueError('invalid GLINK context')
            candidate, flags, level, pc = context
            if not flags & 2:
                ready = cls.enqueue_candidate(ready, candidate, level, pc)
                context_linked = level != 255
        row = cls.replay_ready_queue(ready, outgoing=outgoing)
        return dict(row, observer_selected=row['selected'] == observer, linked=priority != 255,
                    receiver_selected=row['selected'] == receiver, context_linked=context_linked,
                    candidate_is_receiver=False, saved_pc_owner=row['selected'],
                    context_candidate=row['selected'] == receiver and row['saved_return'],
                    restore_verified=False, release_allowed=False)

    @staticmethod
    def replay_cep_cancel(attempts, *, running, flushed, late_queue):
        """Trace try_to_grab_pending retries through clear and a possible producer race."""
        if (type(attempts) is not tuple or not attempts
                or any(x not in ('retry', 'wait') for x in attempts[:-1])
                or attempts[-1] not in ('timer', 'queued', 'idle')
                or any(type(x) is not bool for x in (running, flushed, late_queue))):
            raise ValueError('invalid delayed work cancellation')
        return dict(cancel_result=attempts[-1] != 'idle', waits=attempts.count('wait'),
                    pending_after_clear=late_queue, worker_drained=not running or flushed,
                    quiet_at_return=(not running or flushed) and not late_queue, release_allowed=False)

    @classmethod
    def replay_usb_restart(cls, events, *, lifecycle, workers, **boundary):
        """Distinguish moved-from destructors, thread exit, join and explicit rescan."""
        if (type(lifecycle) is not tuple or type(workers) is not tuple or not workers
                or any(type(t) is not int or t <= 0 for t in workers) or len(set(workers)) != len(workers)):
            raise ValueError('invalid worker list')
        states = dict.fromkeys(workers, 'running')
        transitions = {'running': ('exit', 'exited'), 'exited': ('join', 'joined'),
                       'joined': ('destroy', 'destroyed')}
        rescan = False
        for step in lifecycle:
            if step == 'rescan' and not rescan and all(s == 'destroyed' for s in states.values()):
                rescan = True
                continue
            if (type(step) is not tuple or len(step) != 2 or type(step[1]) is not int
                    or step[1] not in states):
                raise ValueError('invalid listener lifecycle')
            action, tid = step
            if action == 'move' and states[tid] == 'running':
                continue
            if states[tid] not in transitions or action != transitions[states[tid]][0]:
                raise ValueError('invalid thread transition')
            states[tid] = transitions[states[tid]][1]
        exits = tuple(t for t in workers if states[t] != 'running')
        row = cls.replay_usb_recovery(events, workers=workers, exits=exits, **boundary)
        if not rescan:
            row.update(accept_events=False, resync=True, epoch=boundary['epoch'], replay=())
        return dict(row, rescan_requested=rescan, joins_verified=False)

    @classmethod
    def replay_usb_recovery(cls, events, *, workers, exits, missing_through, previous_floor, **boundary):
        """Only accept a new complete snapshot covering the known gap after all exits."""
        if (type(workers) is not tuple or not workers or type(exits) is not tuple
                or any(type(t) is not int or t <= 0 for t in workers + exits)
                or len(set(workers)) != len(workers) or len(set(exits)) != len(exits)
                or not set(exits) <= set(workers) or type(missing_through) is not int
                or not 0 <= missing_through < 2**63
                or type(previous_floor) is not int or previous_floor < 0):
            raise ValueError('invalid listener recovery')
        boundary['previous_floor'] = max(missing_through, previous_floor)
        waiting = tuple(t for t in workers if t not in exits)
        row = cls.replay_listener_replacement(events, stopped=not waiting, **boundary)
        return dict(row, waiting=waiting, release_allowed=False)

    @staticmethod
    def replay_mms_nodes(events):
        """One subscription, two embedded links and a stack head per invocation."""
        if type(events) is not tuple:
            raise ValueError('invalid MMS ownership trace')
        links = {}
        states = {}
        for step in events:
            if (type(step) is not tuple or len(step) != 2 or type(step[1]) is not int or step[1] <= 0):
                raise ValueError('invalid MMS notification')
            action, owner = step
            if action in ('sync', 'async') and owner not in states:
                link = 176 if action == 'sync' else 160
                if link in links:
                    raise ValueError('embedded node still owned')
                links[link] = owner
                states[owner] = 'select'
            elif action == 'unlink' and states.get(owner) == 'return':
                link = next(k for k, v in links.items() if v == owner)
                del links[link]
                states[owner] = 'done'
            elif (action in ('unlock', 'call', 'return')
                  and states.get(owner) == {'unlock': 'select', 'call': 'unlock', 'return': 'call'}[action]):
                states[owner] = action
            else:
                raise ValueError('invalid MMS node transition')
        return dict(owners=links, callbacks_done=all(s in ('return', 'done') for s in states.values()),
                    nodes_drained=not links, release_allowed=False)

    @classmethod
    def replay_charger_open(cls, process, handle, *, opened_name, method12_status, copy_results):
        """Join the pinned first static process to a synthetic successful method 13."""
        if (type(process) is not dict or process.get('name') != b'charger_process'
                or type(opened_name) is not bytes or opened_name != process['name']
                or process.get('entry') != 0x60000000 or process.get('copies') != 5
                or type(process.get('descriptor_words')) is not tuple or len(process['descriptor_words']) != 15
                or type(copy_results) is not tuple or len(copy_results) != 5
                or any(type(code) is not int or not -2**31 <= code < 2**31
                       for code in copy_results + (method12_status,))):
            raise ValueError('invalid charger process binding')
        row = cls.replay_method13(handle, record=(1, 15), descriptor_words=process['descriptor_words'])
        # The five method 83 returns are not folded into the mapping status.
        # Keep a failed copy disqualifying even if method 12 reports success.
        failed = tuple(i for i, code in enumerate(copy_results) if code != 0)
        return dict(row, entry_candidate=process['entry'] if method12_status >= 0 and not failed else None,
                    failed_copies=failed,
                    mappings_verified=False, warm_entry_verified=False)

    @classmethod
    def replay_cep_queue(cls, history, *, item, pending, delay):
        """One validated function 110 item. Reject stale reads before modeling a queue."""
        if (type(history) is not tuple or history.count('lookup') != 1 or history.count('validate') != 1
                or history.count('consume') != 1 or not history or history[-1] != 'consume'
                or type(item) is not int or not 0 <= item < 2**32 or type(pending) is not bool
                or type(delay) is not int or not 0 <= delay < 2**64):
            raise ValueError('invalid CEP queue input')
        lifetime = cls.replay_rx_override(history)
        stale = lifetime['stale_reader']
        admitted = None if stale else not pending
        return dict(lifetime, value=None if stale else item, admitted=admitted,
                    route=('timer' if delay else 'direct') if admitted else None,
                    previous_pending=pending, execution_verified=False)

    @classmethod
    def replay_listener_replacement(cls, events, *, epoch, previous_floor, scan, stopped, loss):
        """Require tagged messages and a fresh, non-regressing snapshot across replacement."""
        if (type(epoch) is not int or epoch < 0 or type(previous_floor) is not int
                or not 0 <= previous_floor < 2**63 or type(scan) is not tuple or type(loss) is not bool):
            raise ValueError('invalid listener boundary')
        accepted = []
        late = 0
        tail = set()
        floor = None
        for entry in scan:
            if type(entry) is not tuple or len(entry) != 2 or type(entry[0]) is not int:
                raise ValueError('untagged listener event')
            generation, event = entry
            if generation == epoch:
                late += 1
                if type(event) is tuple and event and event[0] == 'live':
                    if (len(event) != 3 or type(event[1]) is not int or not 0 < event[1] < 2**63
                            or type(event[2]) is not bytes):
                        raise ValueError('invalid old listener event')
                    tail.add(event[1])
                continue
            if generation != epoch+1:
                raise ValueError('unknown listener generation')
            if type(event) is tuple and len(event) == 2 and event[0] == 'snapshot':
                floor = event[1]
            accepted.append(event)
        row = cls.replay_usb_buffered_scan(events, epoch=epoch, snapshot_epoch=epoch+1,
                                            stopped=stopped, scan=tuple(accepted))
        # Never replay the retiring listener. An event beyond the snapshot
        # seen only on that listener signals a possible handoff gap.
        fresh = {key for key, _ in row['replay']}
        gap = floor is not None and any(key > floor and key not in fresh for key in tail)
        valid = row['accept_events'] and not (loss or gap) and floor is not None and floor >= previous_floor
        return dict(row, gap=gap, epoch=epoch+1 if valid else epoch, resync=not valid, accept_events=valid,
                    late=late, replay=row['replay'] if valid else ())

    @staticmethod
    def replay_mms_snapshot(events):
        """Local RCU section in notify_caller, then indirect calls via +160/+176."""
        if type(events) is not tuple:
            raise ValueError('invalid MMS notification')
        detached = grace = False
        reading = selected = running = 0
        for step in events:
            if step == 'select' and not detached:
                reading += 1
            elif step == 'unlock' and reading:
                reading -= 1
                selected += 1
            elif step == 'call' and selected:
                selected -= 1
                running += 1
            elif step == 'return' and running:
                running -= 1
            elif step == 'detach' and not detached:
                detached = True
            elif step == 'grace' and detached and not reading and not grace:
                grace = True
            else:
                raise ValueError('invalid MMS reader transition')
        return dict(grace=grace, selected=selected, running=running,
                    callbacks_drained=grace and not (selected or running), release_allowed=False)

    @classmethod
    def replay_dual_rollback(cls, handles, *, online, mode, readers):
        """One failed subscribe in a pair. RCU exit does not stop queued work."""
        if (type(handles) is not tuple or len(handles) != 2 or type(online) is not bool
                or type(mode) is not int or not 0 <= mode < 2**32 or type(readers) is not tuple):
            raise ValueError('invalid dual rollback')
        topics = ('common', 'vooc')
        valid = [cls.replay_dual_subscription(t, h, ())['valid'] for t, h in zip(topics, handles)]
        if sum(valid) != 1:
            raise ValueError('expected a partial subscription')
        idx = valid.index(True)
        owner = cls.replay_dual_return(handles, topic=topics[idx], forwarded=handles[idx], events=())
        snapshot = cls.replay_mms_snapshot(readers)
        return dict(failed=topics[1-idx], rollback_slot=owner['handle_slot'],
                    reader_drained=snapshot['callbacks_drained'], grace=snapshot['grace'],
                    check_requested=online and (mode & 15) == 3,
                    work_drained_verified=False, device_rollback_verified=False, release_allowed=False)

    @classmethod
    def replay_spmi_entry(cls, previous, *, cleared_until, lock_init):
        """b17+f474 calls e920. The 16-byte lock ends before the startup flag."""
        row = cls.replay_spmi_clear(previous, cleared_until=cleared_until)
        if type(lock_init) is not bool or lock_init and cleared_until is not None and not row['complete']:
            raise ValueError('incomplete startup clear')
        lock, flag, gate, key = row['words']
        return dict(row, words=(254 if lock_init else lock, flag, gate, key),
                    flag_writer_verified=False, registration_verified=False)

    @staticmethod
    def replay_fault_observer(events):
        """Global slot at fe0122c8 and the adjacent circular fault list."""
        if type(events) is not tuple:
            raise ValueError('invalid observer trace')
        slot = None
        busy, deliveries = [], []
        faults = deque()
        for item in events:
            if (type(item) is not tuple or len(item) != 2 or type(item[1]) is not int
                    or not 0 < item[1] < 2**32):
                raise ValueError('invalid observer event')
            action, thread = item
            if action == 'register':
                if thread in faults:
                    raise ValueError('faulted observer')
                if slot is not None:
                    busy.append(thread)
                elif faults:
                    deliveries.append(('fault', faults.popleft(), thread))
                else:
                    slot = thread
            elif action in ('fault', 'notice'):
                if action == 'fault' and thread in faults:
                    raise ValueError('fault node already linked')
                if slot is None and action == 'fault':
                    faults.append(thread)
                elif slot is not None:
                    if action == 'fault' and thread == slot:
                        raise ValueError('parked observer cannot fault concurrently')
                    deliveries.append((action, thread, slot))
                    slot = None
            else:
                raise ValueError('unknown observer event')
        return dict(slot=slot, busy=tuple(busy), deliveries=tuple(deliveries), pending=tuple(faults),
                    continuation=0xfe0018c4 if slot is not None else None,
                    receiver_resumed_verified=False, release_allowed=False)

    @classmethod
    def replay_method13(cls, handle, *, record, descriptor_words=(), flags=None, alternate_enabled=False):
        """Model the candidate 786b0 handler after open. Inputs are aligned u32 fields."""
        if (type(record) is not tuple or len(record) != 2 or type(descriptor_words) is not tuple
                or any(type(v) is not int or not 0 <= v < 2**32 for v in record + descriptor_words)
                or flags is not None and (type(flags) is not int or not 0 <= flags < 2**32
                                          or descriptor_words)):
            raise ValueError('invalid method 13 registration')
        # +78b04 reads byte 1 of each nonempty descriptor word. The other
        # constructor copies its caller's +76 directly into the parent +44.
        flags_from_list = flags is None
        if flags_from_list:
            flags = int(any(word & 0x100 for word in descriptor_words))
        row = cls.replay_service_query(handle, 0, flag_write=flags, alternate_enabled=alternate_enabled)
        return dict(row, outputs=(record[0], (record[1] << 2) & 0xffffffff, flags),
                    registration_site=0x78b2c if flags_from_list else 0x78e08)

    @classmethod
    def replay_dual_return(cls, handles, *, topic, forwarded, events):
        """A forwarded pointer must identify one live slot before simulating detach."""
        if (type(handles) is not tuple or len(handles) != 2 or type(forwarded) is not int
                or topic not in ('common', 'vooc') or type(events) is not tuple):
            raise ValueError('invalid handle handoff')
        slots = {name: cls.replay_dual_subscription(name, value, ())
                 for name, value in zip(('common', 'vooc'), handles)}
        slot = slots[topic]
        matched = (slot['valid'] and handles.count(forwarded) == 1
                   and handles[0 if topic == 'common' else 1] == forwarded)
        if matched:
            slot = cls.replay_dual_subscription(topic, forwarded, events)
        return dict(slot, matched=matched)

    @staticmethod
    def replay_spmi_clear(previous, *, cleared_until):
        """Exclusive byte cursor in the aligned b17+0xc0 loop, or no entry."""
        addresses = (0x60324688, 0x60324698, 0x6032b2f4, 0x6032b2f8)
        if (type(previous) is not tuple or len(previous) != len(addresses)
                or any(type(v) is not int or not 0 <= v < 2**32 for v in previous)
                or cleared_until is not None and (type(cleared_until) is not int
                    or cleared_until % 8 or not 0x602f9000 <= cleared_until <= 0x603fd940)):
            raise ValueError('invalid startup cursor')
        words = tuple(0 if cleared_until is not None and addr < cleared_until else old
                      for addr, old in zip(addresses, previous))
        return dict(words=words, complete=cleared_until == 0x603fd940,
                    warm_entry_verified=False, release_allowed=False)

    @staticmethod
    def replay_cep_shutdown(events):
        """Host stop protocol. A sender admitted before stop can outlive a cancel."""
        if type(events) is not tuple:
            raise ValueError('invalid CEP shutdown')
        senders = dict.fromkeys(('msg', 'raw_data', 'data'), 0)
        waiting = dict.fromkeys(senders, 0)
        stopped = pending = running = cancelling = drained = False
        for event in events:
            if type(event) is tuple and len(event) == 2:
                action, source = event
                if type(source) is not str or source not in senders:
                    raise ValueError('unknown CEP producer')
                if action == 'enter' and not stopped:
                    senders[source] += 1
                elif action == 'finish' and waiting[source]:
                    waiting[source] -= 1
                elif action in ('queue', 'queue_wait', 'reject', 'reject_wait') and senders[source]:
                    senders[source] -= 1
                    # A sender can still wait if the pending bit prevented
                    # a second enqueue. The wait tests the completion instead.
                    if action in ('queue_wait', 'reject_wait'):
                        waiting[source] += 1
                    if action in ('queue', 'queue_wait'):
                        if pending:
                            raise ValueError('duplicate successful queue')
                        pending = True
                else:
                    raise ValueError('invalid producer transition')
            elif event == 'stop' and not stopped:
                stopped = True
            elif event == 'start' and pending and not running and not cancelling:
                pending, running = False, True
            elif event in ('exit', 'retry') and running:
                if event == 'retry':
                    if pending:
                        raise ValueError('duplicate successful retry')
                    pending = True
                running = False
            elif event == 'cancel' and not cancelling:
                cancelling, pending, drained = True, False, False
            elif event == 'return' and cancelling and not running:
                cancelling = False
                drained = stopped and not any(senders.values()) and not any(waiting.values()) and not pending
            else:
                raise ValueError('invalid CEP work transition')
        return dict(drained=drained, pending=pending, running=running, producers=sum(senders.values()),
                    waiting=sum(waiting.values()), producer_drain_verified=False, release_allowed=False)

    @classmethod
    def replay_service_query(cls, handle, status, *, flag_write=None, alternate_enabled=False):
        """Positive handle branch only. +68 starts at zero even if method 13 omits it."""
        row = cls.replay_allocator_query(handle, status, 0 if flag_write is None else flag_write,
                                         alternate_enabled=alternate_enabled)
        return dict(row, method=13, flag_consumed=status >= 0,
                    output_observed=flag_write is not None, provider_verified=False)

    @staticmethod
    def replay_dual_subscription(topic, handle, events):
        """One subscription. Detach and the grace period are explicit host observations."""
        if (topic not in ('common', 'vooc') or type(handle) is not int
                or not -4095 <= handle < 2**64 or type(events) is not tuple):
            raise ValueError('invalid subscription')
        valid = 0 < handle < 2**64 - 4095
        in_flight = 0
        detached = drained = False
        for event in events:
            if event == 'enter' and valid and not detached:
                in_flight += 1
            elif event == 'return' and in_flight:
                in_flight -= 1
            elif event == 'detach' and valid and not detached:
                detached = True
            elif event == 'grace' and detached and not drained and not in_flight:
                drained = True
            else:
                raise ValueError('invalid subscriber lifetime')
        return dict(handle_slot=56 if topic == 'common' else 64, valid=valid, owner_offset=136,
                    in_flight=in_flight, detached=detached, drained=drained,
                    device_unsubscribe_verified=False, release_allowed=False)

    @classmethod
    def replay_key_caller(cls, bitmap, *, caller, **state):
        """Model the unchecked store after the TLS lookup without writing memory."""
        if type(caller) is not int or caller not in (0x8618, 0x8c60, 0x1872c0):
            raise ValueError('unreviewed key consumer')
        row = cls.replay_key_initialization(bitmap, **state)
        return dict(row, null_store_risk=row['null_result'] is True,
                    unknown_owner=row['reused'] and row.get('stale_lookup') is not False,
                    store_allowed=False)

    @classmethod
    def replay_fault_handoff(cls, queues, *, faulting, observer, priority, continuation,
                             outgoing, parked=False):
        """Inject r16 and r18 separately on the recorded trap branches."""
        if (type(parked) is not bool or type(faulting) is not int or not 0 < faulting < 2**32
                or observer is not None and (type(observer) is not int or not 0 < observer < 2**32)):
            raise ValueError('invalid trap objects')
        if parked or observer is None:
            row = cls.replay_ready_queue(queues, outgoing=outgoing)
            row = dict(row, linked=False, receiver_selected=row['selected'] == faulting,
                       candidate_is_receiver=observer == faulting)
        else:
            row = cls.replay_requeue(queues, candidate=observer, receiver=faulting, priority=priority,
                                     continuation=continuation, outgoing=outgoing)
        return dict(row, context_candidate=row['receiver_selected'] and row['saved_return'],
                    saved_pc_owner=row['selected'], restore_verified=False)

    @classmethod
    def replay_cep(cls, sample, *, online, checked, send_ok, timeout=False):
        """Inject a P9415 byte or read failure on the CEP-gated branch of the worker."""
        if (sample is not None and (type(sample) is not int or not 0 <= sample <= 255)
                or any(type(v) is not bool for v in (online, checked, send_ok, timeout))):
            raise ValueError('invalid CEP observation')
        cep = None
        if online and checked and sample is not None:
            cep = sample if sample < 128 else sample - 256
        if not online:
            outcome = 'offline'
        elif checked and cep is None:
            outcome = 'cep_error'
        elif checked and abs(cep) > 3:
            outcome = 'defer'
        else:
            outcome = 'sent' if send_ok else 'send_error'
        events = ('start', 'timeout', outcome, 'cancel_return') if timeout else ('start', outcome)
        return dict(cls.replay_send_wait(events), cep=cep, outcome=outcome,
                    queue_result_verified=False, producer_drain_verified=False)

    @classmethod
    def replay_cep_override(cls, sample, *, item, valid, send_ok, queued, already_pending=False):
        """Inject a debug item and an independent queue result on the online checked path."""
        if (any(type(v) is not bool for v in (valid, already_pending))
                or item is not None and (type(item) is not int or not 0 <= item < 2**32)
                or valid and item is None or queued is not None and type(queued) is not bool):
            raise ValueError('invalid debug observation')
        row = cls.replay_cep(sample, online=True, checked=True, send_ok=send_ok)
        if valid:
            cep = item if item < 2**31 else item - 2**32
            # cneg w8 wraps INT_MIN. Preserve the observed signed comparison.
            defer = cep != -(2**31) and abs(cep) > 3
            outcome = 'defer' if defer else 'sent' if send_ok else 'send_error'
            row = dict(row, **cls.replay_send_wait(('start', outcome)), cep=cep, outcome=outcome)
        requested = row['retry_ms'] is not None
        if requested != (queued is not None) or queued and already_pending:
            raise ValueError('inconsistent requeue result')
        return dict(row, override_used=valid, queue_return=queued, pending=already_pending or queued is True,
                    independent_feedback_verified=False)

    @classmethod
    def replay_waiter_drop(cls, outstanding, *, waiter, priority, continuation, queues):
        """One decrement at 33e8 and the +172 check. Do not schedule the waiter here."""
        if (type(outstanding) is not int or not 1 <= outstanding < 2**32
                or waiter is not None and (type(waiter) is not int or not 0 < waiter < 2**32)):
            raise ValueError('invalid waiter drop')
        cls.validate_ready_lists(queues)
        attempt = outstanding == 1 and waiter is not None
        ready = queues.copy()
        if attempt:
            ready = cls.enqueue_candidate(queues, waiter, priority, continuation)
        return dict(remaining_count=outstanding-1, waiter_slot=None if attempt else waiter,
                    attempted=attempt, linked=attempt and priority != 255, ready=ready,
                    final_free_verified=False, release_allowed=False)

    @staticmethod
    def replay_named_open(name, entries):
        """First bounded match at 7cf08. Leave fallback and returned object unresolved."""
        if type(name) is not bytes or not name or b'\0' in name or type(entries) is not tuple:
            raise ValueError('invalid service lookup')
        for item in entries:
            if (type(item) is not tuple or len(item) != 3 or type(item[0]) is not bytes
                    or not item[0] or b'\0' in item[0] or type(item[1]) is not int
                    or not 0 < item[1] <= len(item[0])+1 or type(item[2]) is not int
                    or not 0 < item[2] < 2**32):
                raise ValueError('invalid service record')
            key, length, callback = item
            if (name+b'\0')[:length] == (key+b'\0')[:length]:
                return dict(callback=callback, fallback=False, flags_verified=False, release_allowed=False)
        return dict(callback=None, fallback=True, flags_verified=False, release_allowed=False)

    @staticmethod
    def replay_path_dependency(path, sequence, indexed):
        """Host admission for canonical DEVPATH bytes and a stable, older path index.

        Track raw prefix matches separately from directory ancestors. Never use
        a narrowed dependency key to dispatch a different full-width event.
        """
        def canonical(value):
            return (type(value) is bytes and value.startswith(b'/devices/') and b'\0' not in value
                    and all(p not in (b'', b'.', b'..') for p in value.split(b'/')[1:]))

        if (not canonical(path) or type(sequence) is not int or not 0 < sequence < 2**63
                or type(indexed) is not tuple):
            raise ValueError('invalid listener path')
        seen = set()
        candidates = []
        for item in indexed:
            if (type(item) is not tuple or len(item) != 2 or not canonical(item[0])
                    or type(item[1]) is not int or not 0 < item[1] < sequence or item[1] in seen):
                raise ValueError('invalid path index')
            other, key = item
            seen.add(key)
            if other.startswith(path) or path.startswith(other + b'/'):
                candidates.append(key)
        parent = max(candidates, default=None)
        unsafe = any(key >= 2**31 for key in candidates)
        # init uses a signed word for the dependency and a full-width node key.
        low = None if parent is None else parent & 0xffffffff
        narrowed = None if low in (None, 0xffffffff) else low
        if narrowed is not None and narrowed >= 2**31:
            narrowed -= 2**32
        return dict(parent=None if unsafe else parent, resync=unsafe, narrowed=narrowed,
                    sentinel=low == 0xffffffff, alias=narrowed in seen and narrowed != parent,
                    release_allowed=False)

    @classmethod
    def replay_usb_resync(cls, events, *, epoch, snapshot_epoch, stopped, scan):
        """Reopen an empty host index only after a stable scan in the next epoch."""
        if (type(stopped) is not bool
                or any(type(v) is not int or v < 0 for v in (epoch, snapshot_epoch))):
            raise ValueError('invalid rescan')
        row = cls.replay_usb_index(events, drain=stopped)
        snapshot = cls.replay_usb_handoff(scan)
        rebuilt = (row['drained'] and snapshot_epoch == epoch + 1 and not snapshot['resync']
                   and not snapshot['pending'] and not snapshot['started'])
        return dict(row, epoch=snapshot_epoch if rebuilt else epoch, resync=not rebuilt,
                    accept_events=rebuilt)

    @classmethod
    def replay_usb_buffered_scan(cls, events, *, epoch, snapshot_epoch, stopped, scan):
        """Quarantine a finite live batch until the previous listener has drained.

        The scan must include a join and snapshot. Replay only unambiguous
        post-snapshot events in arrival order, before any new callback starts.
        """
        if type(scan) is not tuple or 'pop' in scan:
            raise ValueError('dispatch during USB scan')
        # Check the complete batch for duplicate conflicts, including records
        # already covered by the snapshot. Only the cold subset may reopen.
        batch = cls.replay_usb_handoff(scan)
        boundary = tuple(e for e in scan if e == 'join' or e[0] != 'live')
        row = cls.replay_usb_resync(events, epoch=epoch, snapshot_epoch=snapshot_epoch,
                                    stopped=stopped, scan=boundary)
        valid = row['accept_events'] and not batch['resync']
        pending = batch['pending'] if valid else ()
        records = {entry[1]: entry[2] for entry in scan if entry[0] == 'live'}
        return dict(row, accept_events=valid, resync=not valid, epoch=snapshot_epoch if valid else epoch,
                    replay=tuple((seq, records[seq]) for seq in pending), duplicates=batch['duplicates'])

    @classmethod
    def replay_key_initialization(cls, bitmap, *, gate, old_key, values, allocation=True, setter=0):
        """One thread at b17+260d0. State 2 can expose an older key on failure."""
        if (type(gate) is not int or gate not in (0, 1, 2)
                or type(bitmap) is not int or not 0 <= bitmap < 2**64
                or type(old_key) is not int or not 0 <= old_key < 64
                or type(allocation) is not bool or type(setter) is not int or setter not in (0, 2, 4, 12)
                or type(values) is not tuple or len(values) > 64
                or any(type(v) is not int or not 0 <= v < 2**32 for v in values)):
            raise ValueError('invalid key gate')
        if gate == 1:
            return dict(waiting=True, registration_status=None, reused=False, null_result=None,
                        release_allowed=False)
        if gate == 2:
            # The follower cannot infer registration success from the gate.
            value = values[old_key] if old_key < len(values) else 0
            attempted = not value and allocation
            row = dict(existing=value, registration_status=None, lookup_slot=old_key, stale_lookup=None,
                       setter_called=attempted, released_on_failure=attempted and setter != 0,
                       ownership_verified=False, release_allowed=False)
        else:
            row = cls.replay_stale_key(bitmap, old_key=old_key, values=values,
                                       allocation=allocation, setter=setter)
        return dict(row, waiting=False, reused=bool(row['existing']),
                    null_result=not row['existing'] and (not allocation or setter != 0))

    @classmethod
    def replay_requeue(cls, queues, *, candidate, receiver, priority, continuation, outgoing):
        """Inject the +36 priority and +256 continuation of the object passed to 26f8."""
        if type(receiver) is not int or not 0 < receiver < 2**32:
            raise ValueError('invalid receiver')
        ready = cls.enqueue_candidate(queues, candidate, priority, continuation)
        row = cls.replay_ready_queue(ready, outgoing=outgoing)
        return dict(row, linked=priority != 255, receiver_selected=row['selected'] == receiver,
                    candidate_is_receiver=candidate == receiver)

    @staticmethod
    def replay_send_wait(events):
        """One armed send. Worker events model an invocation already in flight at timeout."""
        if type(events) is not tuple:
            raise ValueError('invalid send trace')
        pending = True
        running = cancelling = False
        credits = 0
        retry_ms = result = None
        for event in events:
            if event == 'start' and pending and not running and not cancelling:
                running, pending, retry_ms = True, False, None
            elif event in ('offline', 'cep_error', 'send_error', 'defer', 'sent') and running:
                running = False
                if event in ('sent', 'defer'):
                    retry_ms = 1000 if event == 'sent' else 3000
                    pending = not cancelling
                else:
                    credits += 1
            elif event == 'matched_reply' and not running:
                pending = False
                credits += 1
            elif event == 'consume' and credits and result is None:
                result = 0
                credits -= 1
            elif event == 'timeout' and result is None and not credits:
                result, cancelling, pending = -110, True, False
            elif event == 'cancel_return' and cancelling and not running:
                cancelling = False
            elif event == 'reinit' and result is not None and not (running or cancelling or pending):
                credits, result, pending, retry_ms = 0, None, True, None
            else:
                raise ValueError('invalid send transition')
        return dict(status=result, credits=credits, running=running, cancelling=cancelling,
                    retry_ms=retry_ms, pending=pending, hardware_verified=False, release_allowed=False)

    @staticmethod
    def replay_trap28(method, *, selector, state, restart=False, outstanding=0, drained=False):
        """Operation 4/5 after a successful lookup and permission gate on the full route."""
        if (type(method) is not int or method not in (4, 5)
                or any(type(v) is not int or not 0 <= v < 2**32 for v in (selector, state, outstanding))
                or type(restart) is not bool or type(drained) is not bool):
            raise ValueError('invalid trap 28 observation')
        status, rewind, parked = 12, False, False
        if not selector:
            if state == (1 if method == 4 else 4):
                state = method
            if state == method:
                rewind = restart
                parked = not restart and method == 5 and outstanding != 0
                status = None if rewind or parked else 0
            else:
                # The wrapper at 6c68/6c70 normalizes a non-49 helper return.
                status = 0
        return dict(status=status, state=state, pc_delta=-4 if rewind else 0,
                    parked=parked, requeue_attempt=parked and drained,
                    final_free_verified=False, release_allowed=False)

    @staticmethod
    def replay_usb_index(events, *, drain=False):
        """Threaded listener only. Keep FIFO entries distinct from the sequence tree.

        A queued duplicate can survive index removal. Flag any ambiguous delivery
        for host resynchronization, even when a fresh node now has the same key.
        """
        if type(events) is not tuple or type(drain) is not bool:
            raise ValueError('invalid listener trace')
        nodes, blocked, generations = {}, {}, {}
        queue = deque()
        active = set()
        wakes = []
        erased = []
        failed = False
        for event in events:
            if type(event) is not tuple or len(event) not in (2, 3):
                raise ValueError('invalid index event')
            kind, key = event[:2]
            if type(key) is not int or not 0 < key < 2**63:
                raise ValueError('invalid sequence')
            if kind == 'add':
                parent = event[2] if len(event) == 3 else None
                if len(event) == 3 and (type(parent) is not int or parent == key or parent not in nodes):
                    raise ValueError('invalid dependency')
                if key not in nodes:
                    generations[key] = generations.get(key, 0) + 1
                    nodes[key] = generations[key]
                else:
                    failed = True
                item = (key, nodes[key])
                if parent is None:
                    queue.append(item)
                    wakes.append(key)
                else:
                    blocked.setdefault(parent, []).append(item)
            elif kind == 'pop' and len(event) == 2 and queue and queue[0][0] == key:
                item = queue.popleft()
                if nodes.get(key) != item[1] or key in active:
                    failed = True
                else:
                    active.add(key)
            elif kind == 'finish' and len(event) == 2 and key in active:
                active.remove(key)
                dependents = blocked.pop(key, ())
                erased.extend((key, child) for child in dependents)
                queue.extend(dependents)
                del nodes[key]
                if dependents:
                    wakes.append(key)
            else:
                raise ValueError('invalid index transition')
        # After an injected producer stop, discard queued references only.
        # In-flight callbacks retain their nodes until explicitly finished.
        discarded = 0
        if drain:
            discarded = len(queue) + sum(map(len, blocked.values()))
            queue.clear()
            blocked.clear()
            nodes = {k: nodes[k] for k in active}
            failed = True
        return dict(erased=tuple(erased), discarded=discarded, drained=drain and not active,
                    indexed=tuple(sorted(nodes.items())), ready=tuple(queue), wakes=tuple(wakes),
                    blocked=tuple((key, tuple(items)) for key, items in sorted(blocked.items())),
                    active=tuple(sorted(active)), resync=failed, device_generation_verified=False,
                    release_allowed=False)

    @classmethod
    def replay_stale_key(cls, bitmap, *, old_key, values, allocation=True, setter=0):
        """Inject the current thread's value table. A non-null lookup skips allocation."""
        if (type(values) is not tuple or len(values) > 64
                or any(type(v) is not int or not 0 <= v < 2**32 for v in values)):
            raise ValueError('invalid thread values')
        row = cls.replay_slot_registration(bitmap, registered=old_key, allocation=allocation, setter=setter)
        key = row['lookup_slot']
        value = values[key] if key < len(values) else 0
        if value:
            row.update(bound_to_new_slot=False, released_on_failure=False)
        return dict(row, existing=value, stale_lookup=row['destructor_slot'] is None,
                    setter_called=not value and allocation, ownership_verified=False)

    @staticmethod
    def validate_ready_lists(queues):
        if type(queues) is not dict:
            raise ValueError('invalid ready lists')
        seen = set()
        for index, entries in queues.items():
            if (type(index) is not int or not 0 <= index < 1024
                    or type(entries) is not tuple or not entries):
                raise ValueError('invalid ready list')
            for entry in entries:
                if (type(entry) is not tuple or len(entry) != 2
                        or any(type(x) is not int or not 0 < x < 2**32 for x in entry)
                        or entry[0] in seen):
                    raise ValueError('invalid saved thread')
                seen.add(entry[0])
        return seen

    @classmethod
    def enqueue_candidate(cls, queues, candidate, priority, continuation):
        seen = cls.validate_ready_lists(queues)
        if (type(priority) is not int or not 0 <= priority <= 255
                or any(type(n) is not int or not 0 < n < 2**32 for n in (candidate, continuation))
                or priority != 255 and candidate in seen):
            raise ValueError('invalid requeue')
        ready = queues.copy()
        if priority != 255:
            ready[priority] = ready.get(priority, ()) + ((candidate, continuation),)
        return ready

    @classmethod
    def replay_ready_queue(cls, queues, *, outgoing):
        """Stable nonempty ready lists keyed by (outer bit * 32 + inner bit)."""
        cls.validate_ready_lists(queues)
        remaining = queues.copy()
        index = min(remaining, default=None)
        selected = continuation = None
        if index is not None:
            head, *tail = remaining.pop(index)
            selected, continuation = head
            if tail:
                remaining[index] = tuple(tail)
        row = cls.replay_trap_schedule(outgoing, selected)
        return dict(row, selected=selected, remaining=remaining, next_index=min(remaining, default=511),
                    saved_return=continuation in (0xfe0018c4, 0xfe0029fc, 0xfe002a70),
                    continuation=continuation)

    @staticmethod
    def replay_fe_completion(payload, *, before, locked, waiting):
        """AE command snapshots at cache update, locked recheck and completion delivery.

        Each token identifies one AE wait in the host trace. None denotes no AE.
        Completion targets shared storage even if a new wait has started.
        """
        if (type(payload) is not int or not 0 <= payload <= 255
                or any(t is not None and (type(t) is not int or t <= 0) for t in (before, locked, waiting))):
            raise ValueError('invalid FE trace')
        return dict(cache_write=None if before is None else payload < 61,
                    cancel_send=locked is not None, complete=locked is not None,
                    wake=waiting if locked is not None else None,
                    changed=before != locked or locked != waiting,
                    fresh_verified=False, release_allowed=False)

    @staticmethod
    def replay_pid_consumer(records, *, found, op4=0, op5=0):
        """One dequeue after the wait. Only record +4 is passed to the next lookup."""
        if (type(records) is not tuple or type(found) is not bool
                or any(type(v) is not int or not -(2**31) <= v < 2**31 for v in (op4, op5))
                or any(type(rec) is not tuple or len(rec) != 2
                       or any(type(x) is not int or not 0 <= x < 2**32 for x in rec) for rec in records)):
            raise ValueError('invalid cleanup queue')
        handle = records[0][0] if records else None
        calls = ()
        if records and found:
            calls = (4,) if op4 else (4, 5)
        return dict(remaining=records[1:], handle=handle, record_release=bool(records), calls=calls,
                    continued=bool(calls and not op4 and not op5),
                    final_free_verified=False, release_allowed=False)

    @classmethod
    def replay_allocator_query(cls, handle, status, flags, *, alternate_enabled):
        """b9+77798 positive handle branch only. Failure requests method 3 on the handle."""
        if (type(handle) is not int or not 0 < handle < 2**31
                or type(status) is not int or not -(2**31) <= status < 2**31):
            raise ValueError('invalid allocator query')
        if status < 0:
            return dict(close_attempt=handle, table=None, release_allowed=False)
        row = cls.replay_group_allocator(flags, alternate_enabled=alternate_enabled)
        return dict(row, close_attempt=None)

    @staticmethod
    def replay_group_allocator(flags, *, alternate_enabled):
        """Only the observed b9+777d4 branch. Both release slots can converge."""
        if type(flags) is not int or not 0 <= flags < 2**32 or type(alternate_enabled) is not bool:
            raise ValueError('invalid group allocator')
        alternate = bool(flags & 1)
        return dict(table=0x22c0b0 if alternate else 0x22c0a8,
                    release=0x7e0ac if alternate else 0x1f864,
                    alternate_heap=alternate and alternate_enabled,
                    reader_drain_verified=False, release_allowed=False)

    @staticmethod
    def replay_track_report(events, *, count=0, elapsed=0):
        """Separate the track work item, the mutable error word and MMS message ownership."""
        if (type(events) is not tuple or type(count) is not int or not 0 <= count <= 10
                or type(elapsed) is not int or not -(2**31) <= elapsed < 2**31):
            raise ValueError('invalid track trace')
        check = pending = running = False
        error = sampled = None
        skipped = 0
        published, freed = [], []
        for event in events:
            if event == 'start_check' and not check:
                check = True
            elif event == 'cancel_check_sync' and check:
                check = False
            elif (type(event) is tuple and len(event) == 2 and event[0] in ('check', 'report')
                  and type(event[1]) is int and 0 < event[1] < 2**32 and (event[0] == 'report' or check)):
                pending, error = True, event[1]
            elif event == 'start_track' and pending and not running:
                if elapsed > 86400:
                    count = 0
                running, pending, sampled = bool(error) and count < 10, False, error
                if running:
                    count += 1
                    elapsed = 0
                skipped += not running
            elif event == 'reread' and running:
                # Optional interleaving between the nonzero guard and 4d43c.
                sampled = error
            elif event in ('alloc_failed', 'publish_failed', 'published') and running:
                if event != 'alloc_failed':
                    (published if event == 'published' else freed).append(sampled)
                    error = 0
                running = False
            else:
                raise ValueError('invalid track transition')
        return dict(check=check, pending=pending, running=running, error=error, published=tuple(published),
                    freed=tuple(freed), skipped=skipped, count=count,
                    unsubscribe_verified=False, release_allowed=False)

    @staticmethod
    def replay_slot_registration(bitmap, *, registered, allocation, setter):
        """b17+260d0 registration winner, followed by a missing per-thread value."""
        if (type(bitmap) is not int or not 0 <= bitmap < 2**64
                or type(registered) is not int or not 0 <= registered < 64
                or type(allocation) is not bool or type(setter) is not int or setter not in (0, 2, 4, 12)):
            raise ValueError('invalid slot registration')
        free = ~bitmap & ((1 << 64) - 1)
        slot = (free & -free).bit_length() - 1 if free else None
        # 2610c publishes state 2 even if the wrapper did not publish a new slot.
        return dict(state=2, registration_status=0 if free else 23, destructor_slot=slot,
                    lookup_slot=slot if free else registered, released_on_failure=allocation and setter != 0,
                    bound_to_new_slot=bool(free and allocation and not setter),
                    startup_write_verified=False, release_allowed=False)

    @staticmethod
    def replay_trap_schedule(outgoing, selected):
        """Common b4+2540 tail. Scheduler selection is injected, not inferred from logging."""
        if (type(outgoing) is not int or not 0 <= outgoing < 256
                or selected is not None and (type(selected) is not int or not 0 < selected < 2**32)):
            raise ValueError('invalid scheduler observation')
        return dict(old_byte=255, selected_byte=None if selected is None else outgoing,
                    target=0x2b6c if selected is None else 0x2af4,
                    receiver_resumed_verified=False, release_allowed=False)

    @classmethod
    def replay_quiet_commands(cls, events):
        """A single outstanding AE or AC wait. No reply generation on the wire is assumed."""
        if type(events) is not tuple:
            raise ValueError('invalid quiet trace')
        pending = None
        valid = cached = False
        timeouts = ignored = 0
        for event in events:
            if type(event) is int and event in (0xae, 0xac) and pending is None:
                pending = event
            elif event in ('timeout', 'complete') and pending is not None:
                timeouts += event == 'timeout'
                pending = None
            elif event == 'reset':
                # RX reset clears +1a42 and +1a44. It does not establish a sender drain.
                cached = valid = False
            elif type(event) is tuple and len(event) == 2 and event[0] == 0xfe:
                reply = cls.replay_rx_feedback(7, 7, 7, cached=cached, valid=valid,
                                               command=pending or 0, response=event[0], payload=event[1])
                cached, valid = reply['cached'], reply['valid']
                ignored += not reply['updated']
            else:
                raise ValueError('invalid quiet operation')
        return dict(pending=pending, timeouts=timeouts, ignored=ignored, cached=cached, valid=valid,
                    fresh_verified=False, release_allowed=False)

    @staticmethod
    def replay_pid_work(mapped, *, closing, same_thread, ready, allocated, empty):
        """Method 40 with caller 3, after successful object and permission checks."""
        if (type(mapped) is not int or not 0 <= mapped < 2**31 or mapped == 3
                or any(type(v) is not bool for v in (closing, same_thread, ready, allocated, empty))):
            raise ValueError('invalid PID dispatch')
        enqueue = not closing and not same_thread and ready and allocated
        return dict(submit=not closing, queued=enqueue, wake=enqueue and empty,
                    direct_cleanup=False, final_free_verified=False, release_allowed=False)

    @staticmethod
    def replay_usb_handoff(events, *, cold_boot_done=False, threaded=True):
        """Host fence around a single cold walk and concurrent live handler calls.

        Preserve FIFO start order. Hold records through the handler, including
        completed keys for this finite replay. Fail closed on conflicting copies.
        """
        if type(events) is not tuple or type(cold_boot_done) is not bool or type(threaded) is not bool:
            raise ValueError('invalid USB handoff')
        # Host history survives removal from the native-style in-flight index.
        records, running = {}, set()
        pending, started = deque(), []
        joined, failed = cold_boot_done, False
        cold_high = 0
        floor = None
        duplicates = 0
        for event in events:
            if event == 'join' and not joined:
                joined = True
                continue
            if event == 'pop':
                if failed or floor is None or not pending or (not threaded and running):
                    raise ValueError('USB dispatch unavailable')
                seq = pending.popleft()
                started.append(seq)
                running.add(seq)
                continue
            if (type(event) is not tuple or len(event) not in (2, 3)
                    or type(event[1]) is not int or not 0 < event[1] < 2**63):
                raise ValueError('invalid USB key')
            kind, seq = event[:2]
            if len(event) == 2:
                if kind == 'finish' and seq in running:
                    running.remove(seq)
                elif kind == 'snapshot' and joined and floor is None:
                    floor = seq
                    failed |= cold_high > floor
                    pending = deque(n for n in pending if n > floor)
                else:
                    raise ValueError('invalid USB boundary')
                continue
            if kind not in ('cold', 'live') or type(event[2]) is not bytes or kind == 'cold' and joined:
                raise ValueError('invalid USB source')
            if kind == 'cold':
                cold_high = max(seq, cold_high)
            if seq in records:
                duplicates += 1
                failed |= records[seq] != event[2]
                continue
            records[seq] = event[2]
            if kind == 'live' and (floor is None or seq > floor):
                pending.append(seq)
        return dict(started=tuple(started), in_flight=tuple(sorted(running)), duplicates=duplicates,
                    indexed=tuple(sorted(running.union(pending))) if threaded else (),
                    pending=tuple(pending), resync=failed or floor is None, release_allowed=False)

    @staticmethod
    def replay_slot_callback(index, replacement, *, length=64, allocation=True):
        """Inject a setter during one destructor. Model only ordinary indices."""
        if (any(type(i) is not int or not 0 <= i < 64 for i in (index, replacement))
                or type(length) is not int or not index < length <= 64 or type(allocation) is not bool):
            raise ValueError('invalid slot context')
        grow = replacement >= length
        failed = grow and not allocation
        # The caller reloads the current table before clearing the original slot.
        return dict(status=2 if failed else 0, replaced_table=grow and not failed,
                    cleared=index, retained=None if failed or index == replacement else replacement,
                    startup_write_verified=False, release_allowed=False)

    @classmethod
    def replay_receiver_restart(cls, copies, *, registered_again=False):
        """Two independent receive attempts. Startup publication alone cannot retry a copy."""
        if (type(copies) is not tuple or len(copies) != 2 or type(registered_again) is not bool
                or any(type(rc) is not int or not -(2**31) <= rc < 2**31 for rc in copies)):
            raise ValueError('invalid receive attempts')
        first = cls.replay_glink_receiver(copy_status=copies[0], context_present=True, callback_present=True)
        blocked = first['error_path'] and not registered_again
        delivered = False
        if not blocked:
            second = cls.replay_glink_receiver(copy_status=copies[1], context_present=True, callback_present=True)
            delivered = second['callback']
        return dict(start_flag=1, first_callback=first['callback'], second_attempt=not blocked,
                    second_callback=delivered, trap_return_verified=False,
                    redelivery_verified=False, release_allowed=False)

    @staticmethod
    def replay_rx_feedback(current, transition, target, *, cached, valid, command, response, payload):
        """One RX dispatch comparison and an independent standard reply observation."""
        if (any(type(v) is not int or not 0 <= v < 2**32 for v in (current, transition, target))
                or any(type(v) is not int or not 0 <= v <= 255 for v in (command, response, payload))
                or type(cached) is not bool or type(valid) is not bool):
            raise ValueError('invalid RX observation')
        action = 'handle' if current == target else 'exit' if current == transition else 'enter'
        index = transition if action == 'enter' else current
        if index > 11:
            action = 'invalid'
        updated = (command, response) in ((0xa5, 0xf5), (0xa6, 0xf6), (0xae, 0xfe))
        if updated:
            cached = response == 0xf6 or (response == 0xfe and payload < 61)
        return dict(action=action, mms_quiet=current == 7, cached=cached, updated=updated,
                    valid=valid or updated, hardware_verified=False, release_allowed=False)

    @staticmethod
    def replay_group_retirement(word, *, returned=True):
        """Trace the object callback and subsequent stores on the observed retirement branch."""
        if type(word) is not int or not 0 <= word < 2**32 or type(returned) is not bool:
            raise ValueError('invalid group word')
        group = word & 127
        steps = ('table_callback',)
        if returned:
            steps += ('clear_table', 'clear_secondary')
        if group and returned:
            steps += ('clear_group_low', 'clear_group_high')
        return dict(group=group, steps=steps, reader_drain_verified=False, release_allowed=False)

    @classmethod
    def replay_equal_cleanup(cls, handle, *, marked, pid, mapped, **lookup):
        """Assume an available reaper and no priority record. Inject PID/handle resolution."""
        if (type(marked) is not bool or type(pid) is not int or not 0 <= pid < 2**31
                or mapped is not None and (type(mapped) is not int or not -1 <= mapped < 2**31)):
            raise ValueError('invalid cleanup route')
        row = cls.replay_cleanup_target(handle, **lookup)
        enqueue = row['equality_hook'] and not marked
        record = cls.replay_retirement_notice((pid,) if enqueue else (), priority_pending=False, waiter=True)
        route = None
        if enqueue:
            route = {None: 'lookup_error', -1: 'abort', 3: 'special'}.get(mapped, 'dispatch')
        return dict(row, notice=record['notice'], route=route, endpoint_verified=False, release_allowed=False)

    @staticmethod
    def replay_usb_batch(cold, live, *, workers, exits, snapshot):
        """One generation of path-matched records after successful synthetic adds.

        Reassemble by source index, not child completion order. Require an independent
        snapshot covering cold events before accepting any newer live events.
        """
        if (any(type(t) is not tuple for t in (cold, live, exits))
                or type(workers) is not int or not 0 <= workers < 2**32
                or type(snapshot) is not int or not 0 <= snapshot < 2**63):
            raise ValueError('invalid coldboot batch')
        count = workers or 4
        finished = set()
        order = []
        failed = False
        for item in exits:
            if (type(item) is not tuple or len(item) != 2 or any(type(x) is not int for x in item)
                    or not 0 <= item[0] < count or item[0] in finished):
                raise ValueError('unknown or duplicate child')
            worker, status = item
            finished.add(worker)
            failed |= status != 0
            order.extend(range(worker, len(cold), count))
        failed |= len(finished) != count
        records = {}
        duplicates = 0
        for i, item in enumerate(cold + live):
            if (type(item) is not tuple or len(item) != 2 or type(item[0]) is not int
                    or not 0 < item[0] < 2**63 or type(item[1]) is not bytes):
                raise ValueError('invalid event')
            seq, payload = item
            failed |= i < len(cold) and seq > snapshot
            if seq in records:
                duplicates += 1
                failed |= records[seq] != payload
            records[seq] = payload
        accepted = () if failed else tuple(k for k in sorted(records) if k > snapshot)
        return dict(worker_indices=tuple(order), duplicates=duplicates, accepted=accepted,
                    resync=failed, device_dedup_verified=False, release_allowed=False)

    @staticmethod
    def replay_wait_buckets(events):
        """Trap 32/17 lookup after the caller's owner check, with no task priorities.

        Only the selected bucket is shared. A wake requires an exact lock address.
        Record a single waiter per key to avoid assuming an ordering policy.
        """
        if type(events) is not tuple:
            raise ValueError('invalid wait trace')
        buckets = {}
        wakes = []
        for event in events:
            if type(event) is not tuple or len(event) != 3:
                raise ValueError('invalid wait event')
            kind, address, context = event
            if (any(type(n) is not int or not 0 <= n < 2**32 for n in (address, context))
                    or not address or address & 7):
                raise ValueError('invalid wait key')
            index = ((address >> 3) & 255) ^ ((context >> 8) & 127)
            chain = buckets.setdefault(index, set())
            if kind == 'wait' and address not in chain:
                chain.add(address)
            elif kind == 'wake':
                wakes.append(address in chain)
                chain.discard(address)
            else:
                raise ValueError('invalid wait operation')
        return dict(wakes=tuple(wakes), pending=sum(map(len, buckets.values())),
                    startup_write_verified=False, release_allowed=False)

    @staticmethod
    def replay_quiet_update(*, result, active, mode, current, flags):
        """Injected quiet election callback, independent of the boot voter's return."""
        if (type(result) is not int or not -(2**31) <= result < 2**31
                or any(type(x) is not int or not 0 <= x <= 255 for x in (active, mode, current, flags))):
            raise ValueError('invalid quiet state')
        requested = int(result != 0)
        schedule = (active == 1 and mode not in (0, 3, 4)
                    and (requested != current or not flags & 1))
        return dict(requested=requested, cancel_rx=schedule, queue_rx=schedule, boot_retry=False,
                    queue_success_verified=False, hardware_verified=False, release_allowed=False)

    @classmethod
    def replay_glink_receiver(cls, *, copy_status, context_present, callback_present):
        """One b17 receive attempt. A new invocation after failure is not implicit."""
        if type(context_present) is not bool or type(callback_present) is not bool:
            raise ValueError('invalid receiver context')
        record = cls.replay_state1_delivery(owner=True, closing=False, copies=(copy_status,))
        error = not record['copied'] or not context_present
        return dict(record, error_path=error, callback=not error and callback_present,
                    teardown_entered=not error, retry_verified=False)

    @classmethod
    def replay_cleanup_target(cls, handle, *, total, alternate_count, stored_handle,
                              linked, permitted, state, primary, counts, auxiliary):
        """One matched operation 4. Inject the +56 link and caller permission checks."""
        lookup = cls.replay_cleanup4(handle, total=total, alternate_count=alternate_count,
                                     stored_handle=stored_handle)
        if (any(type(b) is not bool for b in (linked, permitted, primary, auxiliary))
                or type(state) is not int or not 0 <= state < 2**32
                or type(counts) is not tuple or len(counts) != 2
                or any(type(x) is not int or not 0 <= x < 2**32 for x in counts)):
            raise ValueError('invalid cleanup state')
        entered = lookup['record_offset'] is not None and linked and permitted
        special = state in (4, 5)
        if entered and not special:
            # The two atomic decrements are separate. This is a stable snapshot.
            counts = ((counts[0] - 1) & 0xffffffff, (counts[1] - int(auxiliary)) & 0xffffffff)
        return dict(lookup, status=0 if entered else 12, counts=counts,
                    clear_primary=entered and primary, special=entered and special,
                    equality_hook=entered and not special and counts[0] == counts[1])

    @staticmethod
    def replay_spmi_contention(*, flag, waiters, attempts):
        """One contending thread, after incrementing the high word at lock +4.

        Each observation describes trap status, owner word and atomic commit.
        A status 47 unwinds this waiter even if the owner has become available.
        """
        if (any(type(x) is not int or not 0 <= x < 2**32 for x in (flag, waiters))
                or not waiters or type(attempts) is not tuple):
            raise ValueError('invalid lock state')
        result = retry_status = None
        calls = 0
        for attempt in attempts:
            if (result is not None or type(attempt) is not tuple or len(attempt) != 3
                    or type(attempt[2]) is not bool):
                raise ValueError('invalid wait sequence')
            status, owner, committed = attempt
            if type(owner) is not int or not 0 <= owner < 2**32:
                raise ValueError('invalid owner')
            if retry_status is None:
                if type(status) is not int or not 0 <= status < 2**32:
                    raise ValueError('missing trap result')
                calls += 1
            elif status is not None:
                raise ValueError('atomic retry does not repeat the trap')
            else:
                status = retry_status
            retry_status = None
            if status != 47 and owner != 254:
                if committed:
                    raise ValueError('busy lock')
                continue
            if not committed:
                retry_status = status
                continue
            waiters -= 1
            result = 47 if status == 47 else 0
        return dict(result=result, acquired=result == 0, waiters=waiters, calls=calls,
                    flag=flag, flag_writer_verified=False, release_allowed=False)

    @staticmethod
    def replay_state1_delivery(*, owner, closing, copies):
        """One type 3 record, with externally supplied method 262 invocations.

        Another service call is possible in the model. The observed b17
        receiver itself takes the error path on its first failed copy.
        """
        if (type(owner) is not bool or type(closing) is not bool or type(copies) is not tuple
                or any(type(rc) is not int or not -(2**31) <= rc < 2**31 for rc in copies)):
            raise ValueError('invalid endpoint delivery')
        queued = owner and not closing
        copied = False
        for rc in copies:
            if not queued:
                raise ValueError('no state record to copy')
            if rc == 0:
                queued = False
                copied = True
        return dict(queued=queued, copied=copied, recycled=not queued, endpoint_pointer=None,
                    consumer_ack_verified=False, release_allowed=False)

    @classmethod
    def replay_proxy_table(cls, handle, *, published, retired, slots):
        """Host guard around the 1024-byte table published at object +160.

        The d570 path narrows a nonnegative handle. Bounds and retirement are
        checked independently by the host before using a synthetic snapshot.
        """
        if (type(handle) is not int or not 0 <= handle < 2**31
                or type(published) is not bool or type(retired) is not bool
                or type(slots) is not tuple or (retired and not published)):
            raise ValueError('invalid proxy table')
        index = handle & 0xffff
        available = published and not retired and index < 256
        if not available and slots:
            raise ValueError('unavailable proxy slot')
        result = cls.replay_object_close81(handle, slots=slots) if available else None
        return dict(index=index, close=result, available=available, publication_verified=False,
                    release_allowed=False)

    @classmethod
    def replay_object_close81(cls, handle, *, slots):
        """b9 d570 path only. Samples are (object identity, tag) or an empty slot.

        Each failed identity comparison causes a reload. A tag change on the
        same object affects the put but does not change the compared pointer.
        """
        if (type(handle) is not int or not 0 <= handle < 2**31
                or type(slots) is not tuple or not slots):
            raise ValueError('invalid object close')
        prior = None
        for i, sample in enumerate(slots):
            if sample is None:
                if i + 1 != len(slots):
                    raise ValueError('empty slot ends lookup')
                break
            if (type(sample) is not tuple or len(sample) != 2 or type(sample[0]) is not int
                    or not 0 < sample[0] < 2**32 or type(sample[1]) is not int
                    or not 0x510000 <= sample[1] <= 0x51ffff):
                raise ValueError('invalid slot sample')
            if prior == sample[0]:
                if i + 1 != len(slots):
                    raise ValueError('slot already cleared')
                put = cls.replay_dal_put(sample[1])
                return dict(slot=handle & 65535, removed=prior, put=put, status=min(0, put['result']),
                            identity_changed=i > 1, remote_release_verified=False, release_allowed=False)
            prior = sample[0]
        return dict(slot=handle & 65535, removed=None, put=None, status=-1 if sample is None else None,
                    identity_changed=len(slots) > 1, remote_release_verified=False, release_allowed=False)

    @staticmethod
    def replay_gauge_cache(events):
        """Two readers may both miss the gauge cache before either publishes.

        Track acquisitions by host token, even across replacement. A simulated
        indirect put requires a matching acquisition and an unlinked slot.
        """
        if type(events) is not tuple:
            raise ValueError('invalid gauge trace')
        seen, live, unpublished = set(), set(), set()
        cached = None
        removed = False
        stranded = None
        exit_started = resources_released = global_cleared = False
        subscribers = set()
        readers = readers_at_remove = 0
        works = set()
        topic = False
        for event in events:
            if event == 'queue_check' and 'vooc' in subscribers and not removed:
                works.add('check')
                continue
            if event == 'queue_track' and readers and not removed:
                works.add('track')
                continue
            if event in ('cancel_check', 'drain_track') and event.split('_')[1] in works:
                works.remove(event.split('_')[1])
                continue
            if event == 'register_topic' and not topic and not removed:
                topic = True
                continue
            if event in ('subscribe_common', 'subscribe_vooc') and not removed:
                name = event[10:]
                if name in subscribers:
                    raise ValueError('duplicate subscriber')
                subscribers.add(name)
                continue
            if event in ('drain_common', 'drain_vooc') and event[6:] in subscribers:
                subscribers.remove(event[6:])
                continue
            if event == 'reader_enter' and not removed and not global_cleared:
                readers += 1
                continue
            if event == 'reader_leave' and readers:
                readers -= 1
                continue
            if event == 'unregister' and not exit_started and not removed:
                exit_started = True
                continue
            if event == 'devres' and removed and not resources_released:
                resources_released = True
                continue
            if event == 'external_clear' and not global_cleared:
                global_cleared = True
                continue
            if event == 'remove' and not removed:
                removed = True
                readers_at_remove = readers
                stranded, cached = cached, None
                continue
            if type(event) is not tuple or len(event) != 2 or type(event[1]) is not int:
                raise ValueError('invalid gauge event')
            op, token = event
            if removed and op != 'put':
                raise ValueError('owner retired')
            if op == 'miss_get' and not global_cleared and cached is None and token not in seen:
                seen.add(token)
                live.add(token)
                unpublished.add(token)
            elif op == 'publish' and token in unpublished:
                unpublished.remove(token)
                cached = token
            elif op == 'unlink' and token == cached:
                cached = None
            elif op == 'put' and token in live and token != cached:
                unpublished.discard(token)
                live.remove(token)
            else:
                raise ValueError('invalid gauge ownership')
        return dict(cached=cached, outstanding=tuple(sorted(live)), removed=removed,
                    stranded=stranded if stranded in live else None, pending=tuple(sorted(unpublished)),
                    topic_registered=topic and not resources_released, subscribers=tuple(sorted(subscribers)),
                    readers=readers, readers_at_remove=readers_at_remove, works=tuple(sorted(works)),
                    exit_started=exit_started, resources_released=resources_released,
                    global_exposed=removed and not global_cleared, global_clear_verified=False,
                    indirect_put_verified=False, release_allowed=False)

    @staticmethod
    def replay_channel_completion(events):
        """Keep associated +24 wakes separate from service +104 and endpoint acknowledgements."""
        if type(events) is not tuple:
            raise ValueError('invalid completion trace')
        epoch = 0
        closing = ack = False
        wakes = ignored = 0
        for event in events:
            if event == 'reuse':
                epoch += 1
                closing = ack = False
                continue
            if (type(event) is not tuple or len(event) != 2 or type(event[1]) is not int
                    or event[0] not in ('close', 'wake24', 'wake104', 'state1')):
                raise ValueError('invalid channel event')
            kind, generation = event
            if generation != epoch or kind == 'wake104':
                ignored += 1
            elif kind == 'close' and not closing:
                closing = True
            elif kind == 'wake24':
                wakes += 1
            elif kind == 'state1' and closing and not ack:
                ack = True
            else:
                raise ValueError('invalid close order')
        return dict(epoch=epoch, wakes=wakes, ignored=ignored, state_reported=ack,
                    dedicated_signal_verified=False, release_allowed=False)

    @classmethod
    def replay_startup_revision(cls, previous, *, revision, cold):
        """Static trap 26 table. Selector 1 preserves the dispatcher's r0 = 4."""
        return cls.replay_startup_words(previous, mode4=revision, mode1=4, cold=cold)

    @classmethod
    def replay_context_close(cls, handle, *, limit, site, operation2, operation4=None, default_limit=None):
        """Model one create/replace path and a later close request, independently.

        At 7c518 and 800a0 the caller does not test the operation 2 result.
        The method 3 -> 81 mapping is conditional on the default handler.
        """
        if (site not in (0x75b38, 0x78678, 0x7c518, 0x800a0) or type(site) is not int
                or type(operation2) is not int or not -(2**31) <= operation2 < 2**31):
            raise ValueError('invalid context call')
        checked = site in (0x75b38, 0x78678)
        cleanup = checked and operation2 != 0
        if operation4 is not None and (not cleanup or type(operation4) is not int
                                       or not -(2**31) <= operation4 < 2**31):
            raise ValueError('invalid cleanup result')
        # Method 81 re-reads the limit. Never infer its route from the first dispatch.
        route = None if default_limit is None else cls._qdi_route(handle, default_limit)
        return dict(close_route=cls._qdi_route(handle, limit), close_method=3, default_method=81,
                    default_route=route, checked=checked, cleanup4=cleanup,
                    cleanup_result=operation4, cleanup_checked=False,
                    publication_candidate=checked and operation2 == 0,
                    remote_release_verified=False, release_allowed=False)

    @staticmethod
    def replay_mms_unregister(events):
        """One subscription and independent readers of an item and its override.

        An RCU grace period on unsubscribe is not a lifetime guarantee for a
        borrowed item pointer. Host retirement also requires work drainage.
        """
        if type(events) is not tuple:
            raise ValueError('invalid MMS trace')
        subscription = True
        external = 0
        warned = stopped = drained = False
        readers = set()
        for event in events:
            if event == 'get_by_name' and not stopped:
                external += 1
            elif event == 'put_device' and external:
                external -= 1
            elif event in ('override', 'item') and not stopped and event not in readers:
                readers.add(event)
            elif event in ('put_override', 'put_item') and event[4:] in readers:
                readers.remove(event[4:])
            elif event == 'unsubscribe' and subscription:
                subscription = False
            elif event == 'unregister' and not stopped:
                stopped = True
                warned = subscription or external > 0
            elif event == 'drain' and stopped and not drained:
                drained = True
            else:
                raise ValueError('invalid MMS teardown order')
        # Model only the known holds. A borrowed item is not a device reference.
        no_holds = drained and not subscription and not external
        return dict(nonzero_after_decrement=warned, readers=len(readers), external=external,
                    known_holds_gone=no_holds, borrow_exposed=no_holds and bool(readers),
                    host_quiescent=no_holds and not readers and not warned,
                    lifetime_verified=False, release_allowed=False)

    @staticmethod
    def replay_retirement_notice(handles, *, priority_pending, waiter):
        """b3+2f60. A queued priority record takes precedence over the +100 list."""
        if (type(handles) is not tuple or any(type(x) is not int or not 0 <= x < 2**31 for x in handles)
                or type(priority_pending) is not bool or type(waiter) is not bool):
            raise ValueError('invalid retirement queue')
        pop = waiter and not priority_pending and bool(handles)
        return dict(notice=(4, handles[0]) if pop else None, remaining=handles[int(pop):],
                    callback_drain_verified=False, release_allowed=False)

    @classmethod
    def replay_reaper(cls, pids, *, registered, current, priority_pending=False):
        """Trap 103 operation 5. A PID notice is not an endpoint completion."""
        if any(type(x) is not int or not 1 <= x < 2**32 for x in (registered, current)):
            raise ValueError('invalid reaper thread')
        row = cls.replay_retirement_notice(pids, priority_pending=priority_pending,
                                           waiter=current == registered)
        notice = row['notice']
        return dict(row, exit_pid=notice[1] if notice else None, trap28_op=14 if notice else None,
                    endpoint_verified=False)

    @staticmethod
    def replay_startup_words(previous, *, mode4, mode1, cold):
        """Local 0x103c8 stores followed by two trap 26 results, relative to 0x60324688."""
        if (type(previous) is not bytes or len(previous) != 28 or type(cold) is not bool
                or any(type(x) is not int or not 0 <= x < 2**32 for x in (mode4, mode1))):
            raise ValueError('invalid startup words')
        image = bytearray(28) if cold else bytearray(previous)
        image[:8] = (254).to_bytes(8, 'little')
        image[12:16] = bytes(4)
        image[20:24] = mode1.to_bytes(4, 'little')
        image[24:28] = mode4.to_bytes(4, 'little')
        return dict(image=bytes(image), flag=int.from_bytes(image[16:20], 'little'),
                    scan_cleared=cold, flag_writer_verified=False, release_allowed=False)

    @staticmethod
    def replay_startup_scans(entries):
        """A second startup may observe ready or reuse partial storage. No assumed retry loop."""
        if type(entries) is not tuple:
            raise ValueError('invalid startup trace')
        ready = busy = stale = False
        scans = blocked = resets = 0
        attempted = False
        for event in entries:
            if event == 'cold_start' and not busy:
                ready = attempted = stale = False
                resets += 1
            elif event == 'enter':
                if busy or ready:
                    blocked += 1
                else:
                    busy = True
                    scans += 1
                    stale |= attempted
                    attempted = True
            elif event in ('fail', 'ready') and busy:
                ready = event == 'ready'
                busy = False
            else:
                raise ValueError('invalid startup order')
        return dict(scans=scans, cold_resets=resets, host_blocked=blocked, residual_possible=stale,
                    ready=ready, retry_verified=False, release_allowed=False)

    @staticmethod
    def replay_register_item(previous, *, result=None, override=None, diagnostic=False):
        """MMS string item 20 with an allocated buffer and a resolved callback.

        Model validated debug items or the normal callback (status, bytes written).
        Include untouched bytes to distinguish a returned pointer from a fresh result.
        """
        if (type(previous) is not bytes or len(previous) != 512 or type(diagnostic) is not bool
                or (override is None) == (result is None)):
            raise ValueError('invalid register item')
        if override is not None:
            if type(override) is not bytes or diagnostic:
                raise ValueError('invalid override')
            payload = override[:512]
            status = len(payload)
        else:
            if (type(result) is not tuple or len(result) != 2 or type(result[0]) is not int
                    or not -(2**31) <= result[0] < 2**31 or type(result[1]) is not bytes
                    or len(result[1]) > 512):
                raise ValueError('invalid register reply')
            status, payload = result
        buf = bytearray(previous)
        buf[:len(payload)] = payload
        if status > 0:
            buf[min(status, 511)] = 0
        end = buf.find(0)
        stale = end < 0 or end > len(payload) or (end == len(payload) and status != end)
        candidate = (not diagnostic and override is None and not stale
                     and 0 < status == len(payload) == end < 512)
        return dict(callback_result=0 if status == -524 else status, override=override is not None,
                    tracking_nonempty=bool(buf[0]), stale_possible=stale, terminated=end >= 0,
                    candidate_bytes=end if candidate else 0, release_allowed=False)

    @classmethod
    def replay_scan_retry(cls, first, second, *, reset):
        """Hypothetical second entry with ready still clear after the first scan."""
        if reset not in ('none', 'count', 'cold'):
            raise ValueError('invalid scan reset')
        before = cls.replay_scan_reuse(bytes(113), first, initialized=False)
        if not before['bounded']:
            raise ValueError('unbounded first scan')
        records = before['records']
        if reset == 'count':
            records = bytes(1) + records[1:]
        elif reset == 'cold':
            records = bytes(113)
        after = cls.replay_scan_reuse(records, second, initialized=False)
        return dict(after, starting_count=records[0], retry_verified=False)

    @staticmethod
    def replay_callback_retirement(events):
        """Host lifetime fence for one old object. A bitmap change cannot drain a callback."""
        if type(events) is not tuple:
            raise ValueError('invalid retirement history')
        producers = pending = running = rejected = 0
        closed = bitmap = retired = False
        for event in events:
            if event == 'retain' and not closed:
                producers += 1
            elif event == 'drop' and producers:
                producers -= 1
            elif event == 'post':
                if closed:
                    rejected += 1
                else:
                    pending += 1
            elif event == 'start' and pending:
                pending -= 1
                running += 1
            elif event == 'finish' and running:
                running -= 1
            elif event == 'stop' and not closed:
                closed = True
            elif event == 'bitmap' and not bitmap:
                bitmap = True
            elif event == 'retire' and not retired:
                if closed and not (producers or pending or running):
                    retired = True
                else:
                    rejected += 1
            else:
                raise ValueError('invalid callback order')
        return dict(host_retired=retired, producers=producers, rejected=rejected, pending=pending, running=running,
                    bitmap_cleared=bitmap, callback_drain_verified=False, release_allowed=False)

    @staticmethod
    def replay_glink_copy_window(*, source, destination, length, limit):
        """First requested fd8 chunk only. Absolute addresses must already
        be in the same address space. Overlap never establishes zero-fill.
        """
        if any(type(x) is not int or not 0 <= x < 2**32
               for x in (source, destination, length, limit)):
            raise ValueError('invalid GLINK copy window')
        size = min(length, limit) if source else 0
        bounded = (destination != 0 and size > 0
                   and max(source, destination) + size <= 2**32)
        overlap = None
        if bounded:
            overlap = max(0, min(destination + size, 0xfe12836c)
                          - max(destination, 0xfe128368))
        return dict(requested=size, slot_bytes=overlap, zero_fill_verified=False)

    @staticmethod
    def replay_smem_table(*, state, version=None, previous=None):
        """At the SMEM backend selection point, after a valid record read.
        Pointers use PE-relative offsets. A skipped reload retains unknowns.
        """
        if (type(state) is not int or not 0 <= state < 2**32
                or (previous is not None and (type(previous) is not int
                                               or not 0 <= previous < 2**32))
                or (version is not None if state == 3 else
                    type(version) is not int or not 0 <= version < 2**32)):
            raise ValueError('invalid SMEM selection')
        table = previous
        if state != 3:
            table = 0x60d0 if version >> 16 == 0xb else 0x6208
        return dict(table=table, written=state != 3, synchronized=False)

    @classmethod
    def replay_vooc_descriptor(cls, *, captured, current, disabled, cached):
        """Host snapshot at the +44 check, independent of the notification bit.
        A cached word remains observable even after a descriptor is retired.
        """
        if (not cls._object_identity(captured)
                or (current is not None and not cls._object_identity(current))
                or type(disabled) is not bool or type(cached) is not int or cached not in (0, 1)):
            raise ValueError('invalid VOOC descriptor')
        return dict(raw=cached, rejection=-524 if disabled else None,
                    candidate=cached if not disabled and captured == current else None,
                    replacement_excluded=False)

    @staticmethod
    def replay_glink_mask(*, physical_word, replacement=None):
        """Pinned IDs 105 and 183. Model only positive bounded division and
        shifts below 32. The b3+9030 writer can supersede the initial mask.
        """
        if any(type(v) is not int or not 0 <= v < 2**32
               for v in ((physical_word,) if replacement is None else (physical_word, replacement))):
            raise ValueError('invalid GLINK mask input')
        count = (physical_word - 0x400) // (0x80000 >> 10)
        initial = (1 << count) - 1 if 0 <= count < 32 else None
        return dict(initial=initial, observed=initial if replacement is None else replacement,
                    runtime_verified=False)

    @classmethod
    def replay_endpoint_unbind(cls, *, captured, listed, callback_cleared, in_flight):
        """The name lookup and the transport callback lock are distinct.
        Equal names need not identify the original platform instance.
        """
        if (not cls._object_identity(captured)
                or (listed is not None and not cls._object_identity(listed))
                or type(callback_cleared) is not bool or type(in_flight) is not bool):
            raise ValueError('invalid endpoint removal')
        return dict(clear_target=listed, original_cleared=listed == captured,
                    transport_quiet=callback_cleared and not in_flight,
                    private_reference_released=False, queue_drained=False)

    @staticmethod
    def replay_fv_reply(*, soccp, link_state, flag, gate, reply=None):
        """One FV request reaching battery_chg_write. Model a successful
        transport submission when not suppressed and a single callback.
        No callback field supplies a host epoch or hardware readback.
        """
        if (type(soccp) is not bool or type(link_state) is not int or not 0 <= link_state < 2**32
                or any(type(v) is not int or not 0 <= v < 256 for v in (flag, gate))
                or (reply is not None and (not isinstance(reply, Reply)
                    or any(type(v) is not int for v in
                           (reply.opcode, reply.index, reply.status, reply.size, reply.owner))))):
            raise ValueError('invalid FV response trace')
        opcode = 0x300 if soccp else 0x31
        skipped = link_state == 0 or (gate == 1 and bool(flag & 1))
        if skipped and reply is not None:
            raise ValueError('response attached to suppressed write')
        # 0x33 also signals +488. Other cases and malformed lengths need
        # a separate trace, rather than inferring a timeout from the packet.
        recognized = reply is not None and reply.opcode in (0x31, 0x33, 0x300) and reply.size == 24
        if skipped:
            status = 0
        elif reply is None:
            status = -110
        elif recognized:
            status = -61 if reply.status else 0
        else:
            status = None
        matches = (recognized and reply.opcode == opcode and reply.owner == 0x800a
                   and reply.channel == 'PMIC_RTR_ADSP_APPS')
        return dict(opcode=opcode, submitted=not skipped, status=status,
                    matching_route=matches,
                    index_matches=None if soccp or not matches else reply.index == 8,
                    generation_verified=False,
                    hardware_feedback=False, independent_ocp_verified=False)

    @classmethod
    def replay_fv_cache(cls, overlay, *, property_ok, snapshot, current, request, bypass):
        """Conditional on reaching 1ceb28. Both snapshots are (epoch, count).
        Model the low word before message selection, never a hardware setting.
        """
        if (any(type(pair) is not tuple or len(pair) != 2 or type(pair[0]) is not int
                or not 0 < pair[0] < 2**32 or type(pair[1]) is not int or not 0 <= pair[1] < 2**32
                for pair in (snapshot, current)) or type(bypass) is not bool
                or type(request) is not int or not 0 <= request < 2**31):
            raise ValueError('invalid FV cache observation')
        board = cls.replay_board_pcc(overlay, property_ok=property_ok, status=0, output=snapshot[1])
        product = request if bypass else request * current[1]
        coherent = snapshot == current and board['candidate'] is not None
        return dict(raw_word=product & 0xffffffff, coherent=coherent,
                    candidate=product if coherent and product < 2**31 else None,
                    applied_verified=False, independent_ocp_verified=False)

    @staticmethod
    def replay_platform_rx(*, size, allocated=None, queued=None, unlinked=False, destroyed=False):
        """Existing endpoint callback, not a fresh probe. Withdrawal of the
        platform list entry does not revoke an already captured pointer.
        """
        if (type(size) is not int or not 0 <= size < 2**31
                or type(unlinked) is not bool or type(destroyed) is not bool
                or (type(allocated) is not bool if size >= 12 else allocated is not None)
                or (type(queued) is not bool if allocated and not destroyed else queued is not None)):
            raise ValueError('invalid RPMsg observation')
        attempt = size >= 12 and allocated is True
        status = -22 if size < 12 else -12 if not allocated else None if destroyed else 0
        return dict(status=status, attempted=attempt, queued=queued,
                    after_unlink=attempt and unlinked, unsafe=attempt and destroyed,
                    delivery_verified=False)

    @classmethod
    def replay_vooc_item4(cls, *, previous, sample, notify, message, scheduled=None):
        """Apply the initial numeric descriptor to an asynchronous publication.
        The keep setter may already have suppressed an identical request.
        """
        if any(type(x) is not int or x not in (0, 1) for x in (previous, sample)):
            raise ValueError('invalid VOOC item 4 bit')
        update = cls.replay_mms_numeric(previous=previous, sample=sample, notify=notify)
        publication = cls.replay_mms_async(message=message, updated=update['updated'],
                                           scheduled=scheduled)
        return dict(update, **publication)

    @classmethod
    def replay_glink_chunks(cls, *, source, destination, length, limit, mask):
        """b1+ffc consumes one mask bit per chunk. Only model full pages.
        A selected tail has no verified byte-copy path. Do not advance past it.
        """
        if (type(mask) is not int or not 0 <= mask < 2**32
                or any(type(x) is not int or not 0 < x < 2**32
                       for x in (source, destination, length, limit))
                or max(source, destination) + length > 2**32):
            raise ValueError('invalid copy bounds')
        offset = covered = 0
        selected_tail = None
        # After 32 shifts all remaining chunks skip the copy loop.
        for bit in range(32):
            if offset == length or not (mask >> bit):
                break
            size = min(limit, length - offset)
            if mask & (1 << bit):
                pages, extra = divmod(size, 4096)
                if pages:
                    window = cls.replay_glink_copy_window(
                        source=source + offset, destination=destination + offset,
                        length=pages * 4096, limit=limit)
                    covered += window['slot_bytes']
                if extra:
                    selected_tail = extra
                    break
            offset += size
        return dict(slot_page_bytes=covered, unresolved_tail=selected_tail,
                    copy_verified=False, zero_fill_verified=False)

    @classmethod
    def replay_smem_capture(cls, *, loaded, current, slot):
        """RVA plus host epoch identifies the table observed by a reader.
        A later publication cannot redirect a method already loaded into x8.
        """
        methods = {0x60d0: (0x2570, 0x2674, 0x278c, 0x2810),
                   0x6208: (0x2afc, 0x2b5c, 0x2bb0, 0x2e04)}
        if (type(slot) is not int or slot not in (0, 8, 16, 24)
                or not cls._object_identity(loaded) or loaded[0] not in methods
                or (current is not None and
                    (not cls._object_identity(current) or current[0] not in methods))):
            raise ValueError('invalid SMEM reader snapshot')
        target = methods[loaded[0]][slot // 8]
        return dict(captured=target, candidate=target if loaded == current else None,
                    synchronized=False)

    @classmethod
    def replay_diag_borrow(cls, word):
        """One b15+5e98 get followed by a put only if the get succeeded."""
        if type(word) is not int or not 0x510000 <= word <= 0x51ffff:
            raise ValueError('invalid tagged count')
        if word == 0x51fffd:
            return dict(status=-1, acquired=None, after=word, release_slot=None)
        acquired = {0x51fffe: 0x510000, 0x51ffff: word}.get(word, word + 1)
        result = cls.replay_dal_put(acquired)
        return dict(status=0, acquired=acquired, after=result['after'],
                    release_slot=result['release_slot'])

    @classmethod
    def replay_waiter_capture(cls, caller, waiter, priorities, *, saved_owner, **dispatch):
        """A matching continuation address alone cannot identify its owner."""
        if not cls._object_identity(saved_owner):
            raise ValueError('invalid saved context owner')
        row = cls.replay_trap_dispatch(caller, waiter, priorities, **dispatch)
        row['owner_matches'] = row['selected'] == saved_owner
        row['continuation_matches'] &= row['owner_matches']
        row['waiter_resumed'] &= row['owner_matches']
        return row

    @staticmethod
    def replay_mms_numeric(*, previous, sample, notify, rising=None, falling=0, delta=None):
        """Numeric descriptor (+4 zero), with boolean +5/+7 fields.
        previous is the comparison word at +104, separate from cache +96.
        sample is the signed output seen after the callback, even on failure.
        """
        if (type(notify) is not bool
                or any(type(v) is not int or not -2**31 <= v < 2**31
                       for v in (previous, sample, falling)
                       + tuple(x for x in (rising, delta) if x is not None))):
            raise ValueError('invalid MMS numeric descriptor')
        reference = previous
        if not notify:
            updated = False
        elif ((rising is not None and previous < rising <= sample)
              or (falling != 0 and sample < falling < previous)):
            updated = True
            reference = sample
        elif delta is not None:
            # SUBS / CNEG MI and a signed compare, including INT_MIN.
            distance = (sample - previous) & 0xffffffff
            if distance >= 2**31:
                distance = (-distance) & 0xffffffff
            if distance == 2**31:
                distance = -2**31
            updated = distance >= delta
            if updated:
                reference = sample
        else:
            updated = rising is None and falling == 0
        return dict(cache=sample, reference=reference, updated=updated,
                    callback_success_verified=False)

    @classmethod
    def replay_board_pcc(cls, overlay, *, property_ok, status, output, overridden=False):
        """Mode 2 on the single ADSP child. Track probe fallback even when
        function 433 later succeeds and returns the cached word.
        """
        if (433 not in gauge_functions(overlay) or type(property_ok) is not bool
                or type(overridden) is not bool):
            raise ValueError('invalid board gauge observation')
        configured = 2 if property_ok else 1
        row = cls.replay_pcc_ratio(mode=2, gauge_status=status, batteries=output)
        matches = output == configured
        if not property_ok or overridden or not matches:
            row['candidate'] = None
        return dict(row, probe_default=not property_ok, matches_cache=matches,
                    independent_ocp_verified=False)

    @classmethod
    def replay_ufcs_teardown(cls, *, events, **observation):
        """One old IRQ producer and a worker. A late stop cannot repair an
        earlier release while a callback could still reach the old object.
        """
        if type(events) is not tuple:
            raise ValueError('invalid UFCS lifecycle')
        active = set()
        seen = set()
        masked = stopped = released = unsafe = False
        for event in events:
            if (type(event) is not tuple or len(event) != 2 or type(event[0]) is not str
                    or type(event[1]) is not int or event[1] < 0):
                raise ValueError('invalid UFCS producer')
            op, token = event
            if op == 'irq' and token and token not in seen and not masked:
                seen.add(token)
                active.add(token)
            elif op == 'return' and token in active:
                active.remove(token)
            elif op == 'mask' and not token and not masked:
                masked = True
            elif op == 'stop_worker' and not token and not stopped:
                stopped = True
                unsafe |= not masked or bool(active)
            elif op == 'put' and not token and not released:
                released = True
                unsafe |= not stopped or not masked or bool(active)
            else:
                raise ValueError('invalid UFCS teardown order')
        drained = masked and stopped and not active and not unsafe
        return dict(cls.replay_ufcs_restart(drained=drained, **observation),
                    drained=drained, premature_shutdown=unsafe)

    @classmethod
    def replay_mms_async(cls, *, message, updated, scheduled=None, serviced=None,
                         rescheduled=None):
        """Non-null async publication on the item-update path. A worker can
        already be pending and may pop a different message from the head.
        """
        if (not cls._object_identity(message) or type(updated) is not bool
                or (type(scheduled) is not bool if updated else scheduled is not None)
                or (serviced is None and rescheduled is not None)
                or (serviced is not None and (not cls._object_identity(serviced)
                    or type(rescheduled) is not bool or (not updated and serviced == message)))):
            raise ValueError('invalid asynchronous MMS observation')
        return dict(wrapper_status=0, internal=int(updated), scheduled=scheduled,
                    freed_by_publisher=not updated, worker_popped=serviced == message,
                    next_work=rescheduled, same_message_retry_verified=False)

    @staticmethod
    def replay_pcc_ratio(*, mode, gauge_status=None, batteries=None):
        """VOOC fast-charge work with a strategy present. None denotes a
        missing gauge path or an unwritten output. Track the attempted setter
        argument separately from a candidate based on a successful query.
        """
        if (type(mode) is not int or not 0 <= mode < 2**32
                or (mode != 2 and gauge_status is not None)
                or (gauge_status is not None and
                    (type(gauge_status) is not int or not -2**31 <= gauge_status < 2**31))
                or (batteries is not None and (gauge_status is None or
                    type(batteries) is not int or not -2**31 <= batteries < 2**31))):
            raise ValueError('invalid PCC gauge observation')
        fallback = mode == 2 and (gauge_status is None or gauge_status < 0)
        count = None if mode != 2 else (1 if fallback else batteries or 0)
        ratio = 2 if count == 1 else 1
        return dict(returned_count=count, fallback=fallback, attempted=ratio,
                    candidate=None if fallback or (mode == 2 and count <= 0) else ratio,
                    applied_verified=False, shunt_verified=False)

    @classmethod
    def replay_ufcs_restart(cls, *, previous_epoch, drained, stores, epoch, fifo, cache):
        """Requalify after a gap only with a new observation. Stores are
        ordered offsets observed after stopping old producers. A partial
        reset or empty peek cannot establish fresh history.
        """
        if (type(previous_epoch) is not int or not 0 < previous_epoch < 2**32
                or type(drained) is not bool or type(stores) is not tuple
                or any(type(x) is not int for x in stores)
                or stores not in ((), (968,), (968, 944))):
            raise ValueError('invalid UFCS reset observation')
        complete = drained and len(stores) == 2 and epoch != previous_epoch and bool(fifo)
        row = cls.replay_ufcs_flags(epoch=epoch, fifo=fifo, cache=cache, history_gap=not complete)
        row['history_gap'] = row['candidate'] is None
        return row

    @classmethod
    def replay_diag_writeback(cls, *, captured, current, trap_status):
        """b15+14714, provided the captured object remains alive.
        A later slot observation can disagree even at the same address.
        """
        if (not cls._object_identity(captured)
                or (current is not None and not cls._object_identity(current))
                or type(trap_status) is not int or not -2**31 <= trap_status < 2**32):
            raise ValueError('invalid diagnostic writeback')
        steps = () if trap_status else (('store', captured, 0xf01234b0),
                                        ('call', captured, 0xf01234b0))
        return dict(steps=steps, same_registration=captured == current,
                    next_dispatch_verified=False)

    @staticmethod
    def replay_pcc_voltage_step(*, difference, ratio, previous, target):
        """Only the rising, table-driven branch at 1873a8, in raw units."""
        if (any(type(v) is not int or not -2**31 <= v < 2**31
                for v in (difference, ratio, previous, target))
                or ratio < 1 or not 0 <= previous < target):
            raise ValueError('invalid PCC voltage step')
        steps = ((400, 800), (300, 600), (200, 400), (120, 300), (0, 200))
        increment = next((step for low, step in steps if difference >= low), 0) // ratio
        total = previous + increment
        return dict(increment=increment, control=min(total, target) if total < 2**31 else None,
                    input_sample=None, shunt_verified=False)

    @staticmethod
    def replay_ufcs_overflow(*, inserted, scheduled=None, notified=False,
                             report_queued=None, publish=None):
        """One 4-byte insertion and optional observed event 7 report.
        Enqueue success never implies that a worker ran. A rejected enqueue
        cannot be credited with a report from an already pending worker.
        """
        if (type(inserted) is not int or not 0 <= inserted <= 4
                or type(notified) is not bool
                or (inserted < 4 and type(scheduled) is not bool)
                or (inserted == 4 and scheduled is not None)
                or (notified and scheduled is not True)
                or (notified and type(report_queued) is not bool)
                or (not notified and report_queued is not None)
                or (publish is not None and (report_queued is not True or type(publish) is not int
                                             or not -2**31 <= publish < 2**31))):
            raise ValueError('invalid UFCS overflow trace')
        return dict(result=0 if inserted == 4 else -14, missing_bytes=4-inserted,
                    event=7 if notified else None, report_item=11 if publish is not None else None,
                    report_accepted=publish is not None and publish >= 0,
                    history_gap=inserted < 4, recovery_verified=False)

    @staticmethod
    def replay_rx_shutdown(events):
        """One provider lifetime. Stop and drain are independent host evidence.
        A captured producer may still submit after stop or a completed flush.
        """
        if type(events) is not tuple:
            raise ValueError('invalid RX shutdown trace')
        active, seen = set(), set()
        stopped = flushed = destroyed = unsafe = late = False
        for entry in events:
            if (type(entry) is not tuple or len(entry) != 2 or type(entry[0]) is not str
                    or type(entry[1]) is not int or entry[1] < 0):
                raise ValueError('invalid RX producer event')
            action, token = entry
            if action == 'enter' and token and token not in seen and not stopped:
                active.add(token)
                seen.add(token)
            elif action in ('submit', 'drop') and token in active:
                active.remove(token)
                if action == 'submit':
                    late |= flushed or destroyed
                    unsafe |= destroyed
                    flushed = False
            elif action == 'stop' and not token and not stopped:
                stopped = True
            elif action == 'flush' and not token and not destroyed:
                flushed = True
            elif action == 'destroy' and not token and not destroyed:
                unsafe = not stopped or bool(active) or not flushed
                destroyed = True
            else:
                raise ValueError('invalid RX shutdown order')
        return dict(active=len(active), submitted_after_flush=late, unsafe_destroy=unsafe,
                    ordered=destroyed and not unsafe, driver_sync_verified=False)

    @staticmethod
    def replay_init_map(*, capacity, begin, end):
        """c6b90 pointer append after front block removal, in pointer units."""
        if (any(type(x) is not int for x in (capacity, begin, end))
                or not 0 <= begin <= end <= capacity < 2**61):
            raise ValueError('invalid init map')
        count = end - begin
        if end < capacity:
            mode, dest = 'append', begin
        elif begin:
            mode, dest = 'memmove', begin // 2
        else:
            capacity = max(1, 2 * capacity)
            if capacity >= 2**61:
                return dict(mode='length_abort', begin=None, end=None, moved=0)
            mode, dest = 'allocate', capacity // 4
        return dict(mode=mode, begin=dest, end=dest+count+1,
                    moved=0 if mode == 'append' else count)

    @classmethod
    def replay_operation5_wakes(cls, *, initial, attempts):
        """Append observations for two distinct contexts, without dequeues.
        Only a locked append is usable as the next observed backlog.
        """
        if (type(initial) is not tuple or len(initial) != 2
                or any(type(n) is not int or n < 0 for n in initial)
                or type(attempts) is not tuple):
            raise ValueError('invalid operation 5 contexts')
        pending = list(initial)
        wakes = []
        for attempt in attempts:
            if type(attempt) is not tuple or len(attempt) != 4:
                raise ValueError('invalid operation 5 append')
            mapped, field, lock, trap = attempt
            index = 0 if mapped and field else 1
            if pending[index] is None:
                raise ValueError('queue needs a new observation after lock failure')
            row = cls.replay_operation5_producer(mapped=mapped, field76=field, lock_result=lock,
                                                 backlog=pending[index], trap=trap)
            if row['first']:
                wakes.append((row['head'], row['signal_result']))
            pending[index] = pending[index]+1 if row['lock_acquired'] else None
        return dict(pending=tuple(pending), wake_attempts=tuple(wakes), resumed_verified=False)

    @staticmethod
    def replay_vooc_keep(*, cached, request, allocated=None, publish=None,
                         observed=None, queued=None):
        """One setter attempt, optionally followed by an observed item 4 callback.
        A delayed callback reads current topic data, not the original request.
        """
        def bit(x):
            return type(x) is int and x in (0, 1)

        if not bit(cached) or not bit(request):
            raise ValueError('invalid VOOC keep bit')
        changed = cached != request
        if ((changed and type(allocated) is not bool) or (not changed and allocated is not None)
                or (allocated and (type(publish) is not int or not -2**31 <= publish < 2**31))
                or (not allocated and publish is not None)):
            raise ValueError('invalid VOOC publication path')
        accepted = publish is not None and publish >= 0
        if ((observed is None and queued is not None)
                or (observed is not None and (not accepted or not bit(observed)
                                              or type(queued) is not bool))):
            raise ValueError('invalid VOOC subscription path')
        return dict(cache=request, changed=changed, published=accepted,
                    callback_byte=observed, requeue_result=queued,
                    changed_before_callback=observed is not None and observed != request,
                    worker_finished=False)

    @classmethod
    def replay_rx_drain(cls, *, registration, external, events):
        """Model post-probe-failure withdrawal for one exact client epoch.
        Track captured readers independently from lookup removal.
        """
        if (not cls._object_identity(registration) or not cls._object_identity(external)
                or type(events) is not tuple):
            raise ValueError('invalid RX drain')
        active = set()
        seen = set()
        linked = True
        released = unsafe = False
        for event in events:
            if (type(event) is not tuple or len(event) != 2 or type(event[0]) is not str
                    or type(event[1]) is not int or event[1] < 0):
                raise ValueError('invalid RX event')
            action, reader = event
            if action == 'capture' and reader and reader not in seen and linked:
                seen.add(reader)
                active.add(reader)
            elif action == 'return' and reader in active:
                active.remove(reader)
            elif action == 'unlink' and reader == 0 and linked:
                linked = external != registration
            elif action == 'release' and reader == 0 and not released:
                unsafe = linked or bool(active)
                released = True
            else:
                raise ValueError('invalid RX drain ordering')
        return dict(linked=linked, outstanding=len(active), premature_release=unsafe,
                    drained=not linked and not active and not unsafe,
                    external_cleanup_verified=False)

    @staticmethod
    def replay_ufcs_flags(*, epoch, fifo, cache, history_gap=False):
        """Host observations of complete FIFO words (oldest first) and +968.
        The 20-byte peek consumes nothing. Each pair carries a host epoch.
        Propagate any observed short write until a new complete history is available.
        """
        if (type(epoch) is not int or not 0 < epoch < 2**32 or type(fifo) is not tuple
                or any(type(pair) is not tuple or len(pair) != 2 or type(pair[0]) is not int
                       or not 0 < pair[0] < 2**32 or type(pair[1]) is not int
                       or not 0 <= pair[1] < 2**32 for pair in (*fifo, cache))):
            raise ValueError('invalid UFCS flag observation')
        if type(history_gap) is not bool:
            raise ValueError('invalid UFCS gap marker')
        flags = cache[1]
        same = not history_gap and cache[0] == epoch
        for generation, word in fifo[:5]:
            flags |= word
            same &= generation == epoch
        return dict(flags=flags, peeked=min(5, len(fifo)), consumed=0,
                    candidate=flags if same and len(fifo) <= 5 else None,
                    independent_ocp_verified=False)

    @staticmethod
    def replay_init_growth(*, blocks, start, count, capacity):
        """c50c8 checks the last usable deque position before writing an event."""
        if (any(type(x) is not int or not 0 <= x < 2**60 for x in (blocks, start, count, capacity))
                or blocks > capacity or start + count > max(0, blocks * 73 - 1)):
            raise ValueError('invalid init deque')
        full = start + count == max(0, blocks * 73 - 1)
        reuse = full and start >= 73
        allocate = full and not reuse
        return dict(recycle_front=reuse, block_bytes=4088 if allocate else 0,
                    grow_map=allocate and blocks == capacity,
                    next_start=start - 73 if reuse else start, enqueue_verified=False)

    @staticmethod
    def replay_operation5_producer(*, mapped, field76, lock_result, backlog, trap=None):
        """284e0 selection after successful eligibility and node allocation."""
        if (type(mapped) is not bool or type(field76) is not int or not 0 <= field76 < 2**32
                or type(lock_result) is not int or lock_result not in (0, 47)
                or type(backlog) is not int or backlog < 0
                or (backlog and trap is not None) or (not backlog and type(trap) is not int)):
            raise ValueError('invalid operation 5 producer')
        base = 0xf04ab678 if mapped and field76 else 0xf04ab6b0
        return dict(head=base + 16, lock=base + 32, first=not backlog,
                    signal_result=None if backlog else (0 if trap == 2 else 1),
                    reported=0, ownership_verified=False, lock_acquired=lock_result == 0)

    @staticmethod
    def replay_wired_online(*, cached, present_rc, present_byte, vooc_rc, item4, reread):
        """Plugin cache path after the wired topic check. None means no provider.
        item4 is the observed output word even on error. reread is the later
        byte at work+1405, also writable by the VOOC subscription callback.
        """
        if (any(type(x) is not int or x not in (0, 1) for x in (cached, reread))
                or any(x is not None and (type(x) is not int or not -2**31 <= x < 2**31)
                       for x in (present_rc, vooc_rc))
                or type(present_byte) is not int or not 0 <= present_byte < 256
                or type(item4) is not int or not -2**31 <= item4 < 2**31
                or (vooc_rc is None and item4 != 0)
                or (present_rc is None and present_byte != 0)):
            raise ValueError('invalid wired online observation')
        present = present_rc is not None and present_rc >= 0 and bool(present_byte & 1)
        online = present or bool(reread)
        changed = bool(cached) != online
        stable = bool(item4) == bool(reread)
        valid = present_rc == 0 and vooc_rc == 0 and stable
        return dict(cache=int(online), publication_branch=changed,
                    fallback_changed=not stable, candidate=online if valid else None,
                    delivery_verified=False, input_verified=False)

    @classmethod
    def replay_sc8547a_ufcs(cls, *, result, data, state):
        """Already gated on +218/+210 in the 0x41 handler."""
        return cls.replay_ufcs_block(register=0x41, result=result, data=data, state=state)

    @staticmethod
    def replay_ufcs_block(*, register, result, data, state):
        """Prefix-only transport. Negative results leave old bytes unobserved."""
        if (type(register) is not int or register not in (0x41, 0x43)
                or type(state) is not int or not 0 <= state < 2**32
                or type(result) is not int or not -2**31 <= result <= 3
                or type(data) is not bytes or len(data) != max(0, result)):
            raise ValueError('invalid UFCS block observation')
        raw = data.ljust(3, bytes(1)) if result >= 0 else None
        if raw is not None and state == 1:
            status = raw[1 if register == 0x41 else 0]
            if status & 0xc0 == 0x40:
                state = 2
            elif status & 0x80:
                state = 3
        return dict(cache_write=raw, state=state, complete=result == 3,
                    handler_attempt=True, independent_ocp_verified=False)

    @staticmethod
    def replay_smem_rebuild(*, state, result):
        """34d674, conditional on reaching the final backend call."""
        if (type(state) is not int or not 0 <= state < 2**32
                or (state == 3 and result is not None)
                or (state != 3 and (type(result) is not int or not 0 <= result < 2**32))):
            raise ValueError('invalid SMEM rebuild observation')
        return dict(skipped=state == 3, last_store=None if state == 3 else 3,
                    diagnostic=result is not None and not (result & 255),
                    reset_verified=False, synchronized=False)

    @classmethod
    def replay_wired_publishers(cls, *, flag, synchronous, asynchronous, listener):
        """Plugin work reloads its topic between the separate publish calls.
        None labels an allocation miss. Topic identities include host epochs.
        """
        if (type(flag) is not int or not 0 <= flag <= 255 or not cls._object_identity(listener)
                or any(x is not None and not cls._object_identity(x)
                       for x in (synchronous, asynchronous))):
            raise ValueError('invalid wired publication')
        calls = []
        if synchronous is not None:
            calls.append((synchronous, 19 if flag else 3, 'sync'))
        if asynchronous is not None:
            calls.append((asynchronous, 1, 'async'))
        return dict(calls=tuple(calls), item1_attempt=asynchronous == listener,
                    replaced=None if len(calls) < 2 else synchronous != asynchronous,
                    delivery_verified=False)

    @staticmethod
    def replay_sc8547a_irq(*, enabled, result, data):
        """Model a prefix-only transfer at 0x0e. Never infer vote success."""
        if (type(enabled) is not int or not 0 <= enabled <= 255
                or type(result) is not int or not -2**31 <= result <= 2
                or type(data) is not bytes or len(data) != max(0, result)):
            raise ValueError('invalid SC8547A IRQ transfer')
        bit = bool(data[1] & 8) if result == 2 else None
        return dict(status_bit=bit, report_attempt=enabled == 1 and bit is True,
                    independent_input_verified=False)

    @staticmethod
    def replay_ibus_cache(*, generation, snapshot, reread, secondary):
        """Host observations (epoch, raw word) at +392, +388 and slot 120.
        Track the literal 32-bit addition even when a sample must be rejected.
        """
        if type(generation) is not int or not 0 < generation < 2**32:
            raise ValueError('invalid current generation')
        observations = (snapshot, reread, secondary)
        for i, pair in enumerate(observations):
            if (type(pair) is not tuple or len(pair) != 2 or type(pair[0]) is not int
                    or not 0 < pair[0] < 2**32 or type(pair[1]) is not int
                    or not (-(2**31) if i == 2 else 0) <= pair[1] < 2**31):
                raise ValueError('invalid current observation')
        summed = reread[1] + secondary[1]
        consistent = (all(epoch == generation for epoch, _ in observations)
                      and snapshot == reread and secondary[1] >= 0 and summed < 2**31)
        return dict(saved=snapshot[1], aggregate=summed & 0xffffffff,
                    candidate=summed if consistent else None, units_verified=False,
                    protection_verified=False, write_allowed=False)

    @classmethod
    def replay_loader_trigger(cls, *, event, key, value, lookup):
        """Replay only the early-init loader actions from this vendor script."""
        if (type(event) is not bytes or type(key) is not bytes or b'\0' in event or b'\0' in key
                or (event and (key or value is not None)) or (not event and not key)):
            raise ValueError('invalid init event')
        if not event:
            cls.replay_loader_property(value)
        row = cls.replay_loader_property(lookup)
        # 81968 rejects a property-change event for an action with an event name.
        return row if event == b'early-init' else dict(observed=False, actions=(), started_verified=False)

    @classmethod
    def replay_diag_trap2(cls, *, handle, context, groups):
        """Conditional b15+5c08 lookup. Groups contain (inclusive slot limit, slot map).
        Object identities label host observations, never callable pointers.
        """
        if (type(handle) is not int or not 0 <= handle < 2**31
                or type(context) is not int or not 0 <= context < 2**32
                or type(groups) is not tuple or len(groups) > 256):
            raise ValueError('invalid trap 2 lookup')
        for entry in groups:
            if (type(entry) is not tuple or len(entry) != 2 or type(entry[0]) is not int
                    or not -1 <= entry[0] <= 65535 or type(entry[1]) is not dict
                    or any(type(i) is not int or not 0 <= i <= entry[0]
                           or not cls._object_identity(obj) for i, obj in entry[1].items())):
                raise ValueError('invalid trap 2 group')
        group, low = (handle >> 16) & 255, handle & 65535
        obj = None
        if group < len(groups) and (handle <= 4 or group == context):
            bound, slots = groups[group]
            if low <= bound:
                obj = slots.get(low)
        return dict(group=group, slot=low, candidate=obj, fallback=obj is None,
                    server_verified=False)

    @staticmethod
    def replay_ibus_update(*, entry, payload, transferred):
        """Raw first field of the larger register 0x13 update blocks.
        Reject partial transfers even if both bytes of this field arrived.
        """
        if (type(entry) is not int or entry not in (0x2171c8, 0x2226f8)
                or type(payload) is not bytes or type(transferred) is not int):
            raise ValueError('invalid IBUS update')
        length = 4 if entry == 0x2171c8 else 10
        value = None
        if transferred == len(payload) == length:
            word = int.from_bytes(payload[:2], 'big')
            code = word if length == 4 else word & 0xfff
            value = code * 15 // 8
        return dict(candidate_value=value, requested=length, units_verified=False,
                    physical_shunt_verified=False, protection_verified=False)

    @classmethod
    def replay_smem_readers(cls, *, state, **publication):
        """Only follow 34d69c on a non-skipped, valid publication."""
        if type(state) is not int or not 0 <= state < 2**32:
            raise ValueError('invalid SMEM state')
        if state == 3:
            if publication:
                raise ValueError('publication on skipped branch')
            return None
        words = cls.replay_smem_publication(**publication)['candidate']
        if words is None or not words[1]:
            return None
        return dict(address=words[1], field=words[0] >> 32, count=(words[2] & 0xffff) or 498,
                    synchronized=False)

    @staticmethod
    def replay_loader_property(value):
        """Normal init GetProperty result, conditional on reaching early-init.
        None means no observation. Empty bytes mean an observed empty result.
        """
        if value is not None and (type(value) is not bytes or b'\0' in value):
            raise ValueError('invalid loader property')
        services = {b'native': ('load_dlkm',), b'': ('gki.modprobe', 'vendor.modprobe')}
        return dict(observed=value is not None,
                    actions=None if value is None else services.get(value, ()),
                    started_verified=False)

    @classmethod
    def replay_wired_item(cls, *, status, written, deferred, accepted):
        """Type 1, item 1. The zeroed stack word survives a failed lookup.
        The queue outcome refers to +800 only, after +1072 or +1208.
        """
        if (type(status) is not int or not -(2**31) <= status <= 0
                or (written is not None and (type(written) is not int or not 0 <= written < 2**32))
                or (status == 0 and written is None) or type(deferred) is not bool):
            raise ValueError('invalid wired item observation')
        word = 0 if written is None else written
        events = ('defer',) if deferred else ()
        if word == 0:
            events += ((0, 'read'),)
        if word == 0 and deferred:
            if type(accepted) is not bool:
                raise ValueError('missing upgrade outcome')
            events += ((0, 'clear'), (0, 'accepted' if accepted else 'rejected'))
        elif accepted is not None:
            raise ValueError('unexpected upgrade outcome')
        return dict(word=word, read_failed=status < 0, fresh_input_verified=False,
                    work=cls.replay_wls_deferred(events))

    @classmethod
    def replay_operation5_record(cls, *, wait_result, lock_result, queue, captured, resolved):
        """Separate queue node identity from its +4 handle and later lookup.
        captured and resolved are host (handle, epoch) observations. A miss
        or an unlocked pop cannot establish ownership of the target.
        """
        row = cls.replay_operation5_consumer(wait_result=wait_result, lock_result=lock_result,
                                             queue=queue)
        if ((not queue and (captured is not None or resolved is not None))
                or (queue and not cls._object_identity(captured))
                or (resolved is not None and (not cls._object_identity(resolved)
                                              or captured[0] != resolved[0]))):
            raise ValueError('invalid operation 5 record')
        return dict(node=row['observed_head'], release_path=bool(queue),
                    lookup_miss=bool(queue) and resolved is None,
                    reused=resolved is not None and captured != resolved,
                    target=resolved if row['lock_acquired'] and captured == resolved else None,
                    consumption_verified=False)

    @staticmethod
    def replay_operation5_consumer(*, wait_result, lock_result, queue):
        """One b9+2e378 iteration. Queue is the observation at +2e388,
        not a snapshot from before the wait. Record IDs label host events.
        """
        if (type(wait_result) is not int or not -(2**31) <= wait_result < 2**31
                or type(lock_result) is not int or lock_result not in (0, 47)
                or type(queue) is not tuple or any(type(x) is not int or x <= 0 for x in queue)
                or len(set(queue)) != len(queue)):
            raise ValueError('invalid operation 5 consumer')
        head = queue[0] if queue else None
        return dict(wait_status_discarded=True, lock_acquired=lock_result == 0,
                    observed_head=head, candidate=head if lock_result == 0 else None,
                    unprotected_access=lock_result == 47 and bool(queue),
                    consumption_verified=False)

    @staticmethod
    def replay_diag_handle(*, handle, limit=-1, group_limit=-1, slot_limit=-1, occupied=False):
        """b17+48ec signed bounds. Classify dispatch without invoking a target."""
        if (any(type(x) is not int or not -1 <= x < 2**31
                for x in (handle, limit, group_limit, slot_limit)) or type(occupied) is not bool):
            raise ValueError('invalid diagnostic table')
        if handle == -1:
            raise ValueError('no successful diagnostic open')
        group, slot = divmod(handle, 65536)
        if handle > limit:
            route = 'trap2'
        elif (group and group > group_limit) or slot > slot_limit or not occupied:
            route = 'missing'
        else:
            route = 'local'
        return dict(route=route, group=group, slot=slot, server_verified=False)

    @staticmethod
    def replay_wls_deferred(events):
        """One device, starting idle. Split the load, clear and queue at 91648.
        Reader IDs and write generations are host observations. Queue outcomes
        are supplied, never inferred from the flag or the preceding work.
        """
        if type(events) is not tuple:
            raise ValueError('invalid deferred trace')
        readers = {}
        version = attempts = accepted = 0
        flag = pending = running = overwritten = duplicate = False
        for event in events:
            if type(event) is str:
                if event == 'defer':
                    version += 1
                    flag = True
                elif event == 'enter' and pending and not running:
                    pending, running = False, True
                elif event == 'return' and running:
                    running = False
                else:
                    raise ValueError('invalid upgrade transition')
                continue
            if (type(event) is not tuple or len(event) != 2 or type(event[0]) is not int
                    or event[0] < 0 or type(event[1]) is not str):
                raise ValueError('invalid wired callback')
            reader, action = event
            phase, sampled = readers.get(reader, ('idle', None))
            if action == 'read' and phase == 'idle':
                if flag:
                    readers[reader] = ('loaded', version)
            elif action == 'clear' and phase == 'loaded':
                overwritten |= version != sampled and flag
                duplicate |= not flag
                flag = False
                readers[reader] = ('cleared', sampled)
            elif action in ('accepted', 'rejected') and phase == 'cleared':
                if pending and action == 'accepted':
                    raise ValueError('already pending')
                attempts += 1
                if action == 'accepted':
                    accepted += 1
                    pending = True
                del readers[reader]
            else:
                raise ValueError('invalid deferred producer order')
        return dict(deferred=flag, readers=len(readers), pending=pending, running=running,
                    attempts=attempts, accepted=accepted, overwritten=overwritten,
                    repeated_clear=duplicate, drain_verified=False)

    @staticmethod
    def replay_tlb_prefix(*, head, start, links, reserved, minimum):
        """b3+9abc through 9b94, with an initially empty available count.
        The first inserted halfword aliases the head. Stop at the first
        non-sentinel, even if later slots also look free.
        """
        if (type(links) is not tuple or len(links) != 256
                or any(type(v) is not int or not 0 <= v <= 0xffff for v in links)
                or any(type(v) is not int or not 0 <= v < 2**32
                       for v in (head, start, reserved, minimum))):
            raise ValueError('invalid TLB initialization')
        chain = list(links)
        count = 0
        if head == 0xffff:
            for slot in range(start, 256):
                if chain[slot] <= 0xfffd:
                    break
                chain[slot] = chain[start]
                chain[start] = slot
                count += 1
        valid = head == 0xffff and start < 256 and count >= reserved + minimum
        return dict(links=tuple(chain), scanned=count, available=count-reserved if valid else None,
                    candidate=chain[start] if valid and count > reserved else None,
                    mapping_verified=False)

    @staticmethod
    def replay_smem_publication(*, pointer, words, previous):
        """UEFI 34ec70 branches on null before writing the three cached words."""
        def record(value):
            return (type(value) is tuple and len(value) == 3
                    and all(type(x) is int and 0 <= x < 2**64 for x in value))
        if (type(pointer) is not int or not 0 <= pointer < 2**64
                or not record(previous) or (pointer == 0 and words is not None)
                or (pointer != 0 and not record(words))):
            raise ValueError('invalid SMEM table observation')
        match = pointer != 0 and words[0] & 0xffffffff == 0x49494953
        return dict(cache=words if pointer else previous, signature_match=match,
                    candidate=words if match else None, synchronized=False)

    @classmethod
    def replay_wls_producer(cls, *, owner, current, source, state, counter, accepted,
                            fragments_complete=None):
        """Replay only the observed queue edge. A rejection cannot prove idle."""
        if (not cls._object_identity(owner) or not cls._object_identity(current)
                or type(counter) is not int or not 0 <= counter < 2**32
                or type(state) is not int or type(source) is not str):
            raise ValueError('invalid producer trace')
        if source == 'wired' and 0 <= state <= 255 and fragments_complete is None:
            attempt = state == 1
        elif source == 'store' and state == 1 and type(fragments_complete) is bool:
            attempt = fragments_complete
        elif source == 'store' and state == 2 and fragments_complete is None:
            attempt = True
        else:
            raise ValueError('unsupported producer state')
        if (attempt and type(accepted) is not bool) or (not attempt and accepted is not None):
            raise ValueError('missing or unexpected queue result')
        order = ('clear', 'queue') if source == 'wired' else ('queue', 'clear')
        return {'actions': order if attempt else (), 'state': 0 if attempt else state,
                'counter': counter, 'accepted': accepted, 'stale_owner': owner != current,
                'current_submission': owner == current and accepted is True,
                'drained': False}

    @staticmethod
    def replay_diag276(*, copy_status, subsequent_allocations):
        """After the 148-byte allocation, track copy and each reached allocation."""
        if type(copy_status) is not int or not -(2**31) <= copy_status < 2**31 or type(subsequent_allocations) is not tuple:
            raise ValueError('invalid method 83 trace')
        if copy_status < 0:
            if subsequent_allocations:
                raise ValueError('allocation after failed copy')
            return {'copy_ok': False, 'continued': False, 'allocation_failure': False,
                    'callback_verified': False, 'object_lifetime_verified': False}
        if (not 1 <= len(subsequent_allocations) <= 4
                or any(type(ok) is not bool for ok in subsequent_allocations)
                or not all(subsequent_allocations[:-1])
                or (len(subsequent_allocations) < 4 and subsequent_allocations[-1])):
            raise ValueError('invalid diagnostic allocation trace')
        # The caller accepts any nonnegative result. The traced +5294
        # implementation only returns -1 or 0.
        return {'copy_ok': copy_status == 0, 'continued': True,
                'allocation_failure': not subsequent_allocations[-1],
                'callback_verified': False, 'object_lifetime_verified': False}

    @staticmethod
    def replay_operation5_notifications(*, backlog, results):
        """Each successful append supplies trap 17's result or None for no call."""
        if type(backlog) is not int or backlog < 0 or type(results) is not tuple:
            raise ValueError('invalid operation 5 queue')
        signals = []
        for result in results:
            if backlog == 0:
                if type(result) is not int:
                    raise ValueError('missing first signal')
                signals.append(0 if result == 2 else 1)
            elif result is not None:
                raise ValueError('unexpected signal on nonempty queue')
            backlog += 1
        return {'queued': backlog, 'signal_results': tuple(signals),
                'delivery_confirmed': False}

    @classmethod
    def replay_wls_upgrade_count(cls, *, initial, events):
        """Replay the shared retry_num word, separating load, store and test.
        'local' compares w3. 'reload' models the load after _printk.
        Events identify the calling work instance, not a per-instance counter.
        """
        if (type(initial) is not int or not 0 <= initial < 2**32 or type(events) is not tuple):
            raise ValueError('invalid wireless retry trace')
        word = initial
        version = 0
        active = {}
        decisions = []
        stale = False
        for event in events:
            if (type(event) is not tuple or len(event) != 2 or not cls._object_identity(event[0])
                    or type(event[1]) is not str):
                raise ValueError('invalid wireless retry event')
            key, action = event
            phase, value, observed = active.get(key, ('idle', None, None))
            if action == 'load' and phase == 'idle':
                active[key] = ('loaded', word, version)
            elif action == 'store' and phase == 'loaded':
                stale |= observed != version
                word = (value + 1) & 0xffffffff
                version += 1
                active[key] = ('stored', word, version)
            elif action in ('local', 'reload') and phase == 'stored':
                compared = word if action == 'reload' else value
                retry = compared < 5 or bool(compared & 0x80000000)
                decisions.append((key, compared, retry))
                if retry:
                    del active[key]
                else:
                    active[key] = ('limit', compared, version)
            elif ((action == 'clear_limit' and phase == 'limit')
                  or (action == 'clear_837ac' and phase == 'idle')):
                active.pop(key, None)
                word = 0
                version += 1
            else:
                raise ValueError('invalid wireless retry ordering')
        return dict(counter=word, stale_store=stale, decisions=tuple(decisions),
                    unfinished=tuple(active), requeue_verified=False, release_allowed=False)

    @classmethod
    def replay_waiter_priority(cls, *, handles, base, previous, head, waiter):
        """b3+4510 seeds two words. Only type 3 supplies a priority byte.
        The +4854 store belongs to the direct receive path, not +3030.
        """
        if any(type(p) is not int or not 0 <= p <= 255
               for p in (base, previous) + (() if head is None else (head,))):
            raise ValueError('invalid waiter priority')
        row = cls.replay_retirement_notice(handles, priority_pending=head is not None,
                                          waiter=waiter)
        priority = min(base, head) if head is not None else base
        delivery = waiter and (head is not None or row['notice'] is not None)
        return dict(row, priority=priority, priority_changed=priority != previous,
                    direct_context_store=delivery and priority != previous,
                    resume_verified=False)

    @staticmethod
    def replay_wls_system_work(events):
        """Host trace starting at probe, with both probe works outstanding.
        Track the init callback's children even after private queue destruction.
        A drain is an observed synchronous return after producer shutdown.
        """
        init, quiet, upgrade, usb, complete = 0xed0, 0x14a8, 0x320, 0x430, 0x10f0
        pending = {init, quiet}
        active = set()
        stopped = destroyed = exposed = False
        if type(events) is not tuple:
            raise ValueError('invalid wireless work trace')
        for event in events:
            if event == 'private_destroyed' and not destroyed:
                destroyed = True
            elif event == 'producers_stopped' and not stopped:
                stopped = True
            elif type(event) is tuple and len(event) == 2 and type(event[1]) is int:
                action, work = event
                if action == 'enter' and work in pending and work not in active:
                    pending.remove(work)
                    active.add(work)
                    exposed |= work == upgrade
                elif action == 'return' and work in active:
                    active.remove(work)
                elif (action == 'queue' and init in active and not stopped
                      and work in (init, usb, complete, upgrade)):
                    pending.add(work)
                elif action == 'retry' and work == upgrade and work in active and not stopped:
                    pending.add(work)
                elif action == 'cancel_sync' and work in pending and work not in active:
                    # Observed return for this instance. Producers can still enqueue again.
                    pending.remove(work)
                elif action == 'drain' and stopped and work in pending and work not in active:
                    pending.remove(work)
                else:
                    raise ValueError('invalid wireless work transition')
            else:
                raise ValueError('invalid wireless lifecycle event')
        return dict(outstanding=tuple(sorted(active | pending)), private_destroyed=destroyed,
                    upgrade_exposed=exposed, host_quiescent=stopped and not active and not pending,
                    release_allowed=False, firmware_write_verified=False)

    @staticmethod
    def replay_wls_teardown(events, *, withdrawal=None, queued=True):
        """Both probe timers use system_wq. Model the nonzero quiet interval path."""
        if type(events) is not tuple:
            raise ValueError('invalid wireless history')
        if type(queued) is not bool:
            raise ValueError('invalid queue result')
        # A false return cannot exclude an already pending instance.
        pending = {'init', 'quiet'}
        stopped = destroyed = False
        callback = False
        boot_vote = True
        for event in events:
            if event == 'stop' and not stopped:
                stopped = True
            elif event == 'quiet_callback' and 'quiet' in pending:
                pending.remove('quiet')
                callback = True
                boot_vote = False if withdrawal == 0 else None
            elif event in ('reset_quiet_mode', 'clear_audio_mode'):
                continue  # same votable, distinct clients
            elif event == 'shutdown_trx':
                # +188 and +210 are disjoint from both probe works.
                continue
            elif event == 'destroy_private' and not destroyed:
                destroyed = True
            elif event in ('drain_init', 'drain_quiet') and stopped and event[6:] in pending:
                pending.remove(event[6:])
            else:
                raise ValueError('invalid wireless shutdown order')
        if withdrawal is not None and (not callback or type(withdrawal) is not int
                                       or not -(2**31) <= withdrawal < 2**31):
            raise ValueError('invalid withdrawal result')
        return dict(vote_exposed='quiet' in pending, boot_vote=boot_vote,
                    withdrawal_checked=False, hardware_verified=False, local_retry=False,
                    withdrawal_attempted=callback, queue_accepted=queued,
                    host_quiescent=stopped and not pending,
                    private_destroyed=destroyed, cancellation_verified=False, release_allowed=False)

    @classmethod
    def replay_wls_reprobe(cls, remaining, *, drained):
        """Old worker snapshots the budget, new probe succeeds, old commit may follow."""
        if type(drained) is not bool:
            raise ValueError('invalid drain state')
        events = (('a', 'read'), ('a', 'commit'), ('b', 'success'))
        if not drained:
            events = (events[0], events[2], events[1])
        state = cls.replay_wls_interleaving(events, remaining=remaining)
        return dict(state, old_pending=bool(state['queued']) and not drained,
                    host_accept_old=False, overlap_verified=False)

    @classmethod
    def replay_saved_dispatch(cls, saved, limits, *, selected, updated, selector):
        """Assume the b15 saved word reaches method 61 and a shared record is edited after attach."""
        if (any(type(i) is not int or not 0 <= i <= 6 for i in (selected, updated))
                or type(selector) is not int or not 0 <= selector <= 255):
            raise ValueError('invalid selector update')
        copied = cls.PROFILE_SELECTORS[selected]
        return dict(routes=cls.replay_method61_routes(saved, limits), copied=copied,
                    next_copy=selector if updated == selected else copied,
                    handle_origin_verified=False, release_allowed=False)

    @staticmethod
    def replay_gauge_output(overlay, function, capacity, *, length=None, formatted=None):
        """One enabled child. Bound the host view even when snprintf reports a larger length."""
        if (type(function) is not int or function not in (458, 472, 499)
                or type(capacity) is not int or not 0 <= capacity < 2**31
                or (length is not None and (type(length) is not int or not -(2**31) <= length < 2**31))
                or (formatted is not None and (type(formatted) is not int or not 0 <= formatted < 2**31))):
            raise ValueError('invalid virtual gauge output')
        supported = function in gauge_functions(overlay)
        called = supported and capacity > 0
        if called != (length is not None):
            raise ValueError('unexpected child response')
        fallback = called and length < 0 and length != -524
        if fallback != (formatted is not None):
            raise ValueError('unexpected diagnostic length')
        reported = formatted if fallback else (length if called and length >= 0 else 0)
        # A diagnostic may be truncated and never represents a measurement.
        # 0x1c62a4 rejects equality on the ADSP register-info path.
        fits = reported < capacity if function == 458 else reported <= capacity
        usable = called and not fallback and 0 < reported and fits
        return dict(supported=supported, called=called, reported=reported, diagnostic=fallback,
                    exceeds_capacity=reported > capacity, truncated=fallback and reported >= capacity,
                    candidate_bytes=reported if usable else 0, binding_verified=False, release_allowed=False)

    @classmethod
    def replay_scan_reuse(cls, records, reads, *, initialized):
        """Model the unreset count and skipped rows. The host tracks which base SIDs were rewritten."""
        if (type(records) is not bytes or len(records) != 113 or type(reads) is not tuple
                or type(initialized) is not bool or (initialized and reads)):
            raise ValueError('invalid PMIC scan history')
        image = bytearray(records)
        sid = 0
        rewritten = []
        bounded = True
        for read in reads:
            if sid >= 14 or not bounded or type(read) is not tuple or len(read) != 3:
                raise ValueError('invalid scan continuation')
            pos = 1 + 8 * sid
            row = cls.replay_spmi_identification(sid, bytes(image[pos:pos+8]), *read)
            image[pos:pos+8] = row['record']
            if row['counted']:
                rewritten.append(sid)
                image[0] = (image[0] + 1) & 255
                bounded = row['bounded']
            sid = row['next_sid']
        if not initialized and bounded and sid < 14:
            raise ValueError('incomplete scan')
        # The later match loop visits physical rows, even when a multi-SID record skipped one.
        matches = ()
        if not initialized and bounded:
            models = (71, 32, 41, 46, 50, 60, 68, 76, 89, 90, 91)
            matches = tuple(i for i in range(14) if image[1 + 8*i] in models)[:2]
        return dict(records=bytes(image), rewritten=tuple(rewritten), matches=matches,
                    residual_matches=tuple(i for i in matches if i not in rewritten),
                    count_matches=len(rewritten) == image[0] if not initialized else None,
                    bounded=bounded, fresh_verified=False, release_allowed=False)

    @staticmethod
    def replay_object_drop(refs, secondary, *, secondary_flag, retire, owner_flags, active, handle):
        """Reference decrement and a separate candidate retirement request under the object lock."""
        if (any(type(x) is not int or not 0 <= x <= 0xffffffff
                for x in (refs, secondary, owner_flags, active, handle))
                or any(type(x) is not bool for x in (secondary_flag, retire))
                or refs == 0 or (secondary_flag and secondary == 0)):
            raise ValueError('invalid object drop')
        refs -= 1
        secondary -= int(secondary_flag)
        recycled = retire and bool(owner_flags & 4) and active == 1
        return dict(refs=refs, secondary=secondary, equal=refs == secondary, zero=refs == 0,
                    recycled=recycled, next_handle=(handle + 128) & 0x7fffffff if recycled else handle,
                    callback_drain_verified=False, release_allowed=False)

    @classmethod
    def replay_method61_routes(cls, handle, limits):
        """b9 forwards its incoming r0 in r1 twice. Limits are independent b15 snapshots."""
        if (type(handle) is not int or not 0 <= handle < 2**31 or type(limits) is not tuple
                or len(limits) != 2):
            raise ValueError('invalid method 61 snapshots')
        return tuple((method, cls._qdi_route(handle, limit)) for method, limit in zip((44, 83), limits))

    @staticmethod
    def replay_usb_scan(site, target, events):
        """Replay exact DEVPATH or DEVNAME matching on previously authenticated events.

        A poll may supply the first match, but a match does not repair a short
        write. Host generations remain independent of the callback's match bit.
        """
        sites = {0xd9b24: (0xda9e0, b'DEVPATH=', 0xd9bb0),
                 0xda634: (0xdaf88, b'DEVNAME=', 0xda6a8)}
        if (type(site) is not int or site not in sites or type(events) is not tuple
                or type(target) is not bytes or not target or b'\0' in target):
            raise ValueError('invalid scan')
        callback, prefix, poll_site = sites[site]
        epoch = stale = 0
        matched = polling = failed = retry_required = False
        for event in events:
            if event == 'rescan':
                epoch += 1
                matched = polling = failed = False
                continue
            if type(event) is not tuple or len(event) != 3 or type(event[1]) is not int:
                raise ValueError('invalid scan event')
            kind, generation, value = event
            if generation != epoch:
                stale += 1
                continue
            if matched:
                raise ValueError('callback stopped')
            if kind == 'poll' and not polling and value is None:
                polling = True
            elif kind == 'write' and not polling and type(value) is int and -4095 <= value <= 4:
                if value != 4:
                    failed = retry_required = True
                elif not failed:
                    retry_required = False
            elif kind == 'packet' and type(value) is bytes:
                if len(value) >= 8192 or not value.endswith(b'\0'):
                    failed = True
                    continue
                fields = [f[len(prefix):] for f in value.split(b'\0') if f.startswith(prefix)]
                if len(fields) > 1:
                    failed = True
                matched = fields == [target]
            else:
                raise ValueError('invalid scan order')
        return dict(callback=callback, poll_site=poll_site if polling else None, epoch=epoch,
                    matched=matched, stale=stale, needs_rescan=failed or retry_required or not matched,
                    sequence_verified=False, release_allowed=False)

    @staticmethod
    def replay_usb_stream(events):
        """Synthetic listener for already authenticated, path-matched packets.

        A local generation labels each queued packet. After loss or recreation
        only a fresh snapshot may establish a sequence floor. Do not emulate
        atoll's permissive prefix parsing for host decisions.
        """
        if type(events) is not tuple:
            raise ValueError('invalid listener trace')
        epoch = 0
        floor = None
        short_writes = 0
        retry_walk = write_confirmed = False
        # A cold walk produces synthetic adds. Keep them provisional until
        # an independent snapshot covers the highest observed sequence.
        walking = False
        provisional = None
        accepted = []
        discarded = 0
        for event in events:
            if event in ('rebuild', 'overflow', 'coldboot'):
                walking = event == 'coldboot'
                write_confirmed = False
                provisional = None
                epoch += 1
                floor = None
                continue
            if type(event) is not tuple or len(event) != 3 or type(event[1]) is not int:
                raise ValueError('invalid listener event')
            kind, generation, data = event
            if kind == 'add_write':
                if type(data) is not int or not -4095 <= data <= 4:
                    raise ValueError('invalid synthetic add result')
                if generation != epoch:
                    discarded += 1
                elif not walking:
                    raise ValueError('no cold walk')
                elif data == 4:
                    write_confirmed = True
                else:
                    # Fail the entire walk. Never splice a delayed old add into a retry.
                    short_writes += 1
                    retry_walk = True
                    epoch += 1
                    walking = False
                    provisional = floor = None
                continue
            if kind == 'callback_stop':
                if data is not None:
                    raise ValueError('invalid callback stop')
                if generation == epoch:
                    epoch += 1
                    walking = False
                    provisional = floor = None
                else:
                    discarded += 1
                continue
            if kind == 'snapshot':
                if (generation != epoch or floor is not None or type(data) is not int
                        or not 0 <= data < 2**63
                        or (walking and (provisional is None or data < provisional))):
                    raise ValueError('invalid listener snapshot')
                if retry_walk and not (walking and write_confirmed):
                    raise ValueError('incomplete coldboot retry')
                walking = retry_walk = False
                provisional = None
                floor = data
                continue
            if kind != 'packet' or type(data) is not bytes:
                raise ValueError('invalid listener packet')
            if generation != epoch or (floor is None and not walking):
                discarded += 1
                continue
            overflow = len(data) >= 8192
            fields = [] if overflow else [f[7:] for f in data.split(b"\0") if f.startswith(b'SEQNUM=')]
            if (not data.endswith(b"\0") or len(fields) != 1 or len(fields[0]) > 19
                    or not fields[0].isdigit() or int(fields[0]) >= 2**63):
                # An unnumbered coldboot event leaves no reliable upper bound.
                if overflow or walking:
                    epoch += 1
                    walking = False
                    provisional = floor = None
                discarded += 1
                continue
            seq = int(fields[0])
            if walking:
                if provisional is None or seq > provisional:
                    provisional = seq
                else:
                    discarded += 1
                continue
            if seq <= floor:
                discarded += 1
                continue
            floor = seq
            accepted.append((epoch, seq))
        return dict(accepted=tuple(accepted), discarded=discarded, epoch=epoch,
                    provisional=provisional, needs_snapshot=floor is None, failed_writes=short_writes,
                    generation_verified=False, release_allowed=False)

    @classmethod
    def replay_usb_rebuild(cls, events, *, bind_seq, message_seq, packet_size, capacity):
        """A host sequence floor supplements the local device and socket lifetime checks.

        Global numbers may skip unrelated events. Reject ambiguous wrap until
        a new baseline is established. Sequence alone never identifies a device.
        """
        if any(type(n) is not int or not 0 <= n < 2**64 for n in (bind_seq, message_seq)):
            raise ValueError('invalid uevent sequence')
        state = cls.replay_usb_receive(events, packet_size=packet_size, capacity=capacity)
        return dict(state, newer=message_seq > bind_seq,
                    host_candidate=state['host_candidate'] and message_seq > bind_seq,
                    generation_verified=False)

    @staticmethod
    def replay_usb_receive(events, *, packet_size, capacity):
        """Single queued bind notification, with a host guard for teardown or path reuse."""
        if (type(events) is not tuple or any(type(x) is not int or not 0 < x < 2**31
                                             for x in (packet_size, capacity))):
            raise ValueError('invalid USB receive trace')
        stage = 0
        generation = 1
        present = True
        closed = purged = candidate = deferred = False
        order = ('queue', 'notify', 'receive', 'access', 'apply')
        for event in events:
            if event == 'remove' and present:
                present = False
            elif event == 'rebind' and not present:
                present = True
                generation += 1
            elif event == 'rollback' and not present:
                generation += 1
            elif event == 'close' and not closed:
                closed = True
            elif event == 'defer_rcu' and closed and not (purged or deferred):
                deferred = True
            elif event == 'rcu_callback' and deferred:
                deferred = False
                purged = True
            elif event == 'purge_rx' and closed and not (purged or deferred):
                purged = True
            elif event == 'purge_other' and closed:
                continue
            elif stage < len(order) and event == order[stage]:
                if closed and stage < 3:
                    raise ValueError('closed receive socket')
                if event == 'queue' and (not present or generation != 1):
                    raise ValueError('missing original device')
                if event == 'access':
                    candidate = present and generation == 1 and capacity >= packet_size
                if event == 'apply':
                    candidate &= present and generation == 1
                stage += 1
            else:
                raise ValueError('invalid USB notification order')
        return dict(received=stage >= 3, truncated=stage >= 3 and packet_size > capacity,
                    queued=0 < stage < 3 and not purged, deferred=deferred,
                    host_candidate=stage == 5 and candidate and not closed, delivery_verified=False,
                    access_verified=False, release_allowed=False)

    @classmethod
    def replay_spmi_identification(cls, sid, previous, before, samples, payload, *, fallback_bit=None):
        """One local seven-byte read. Preserve untouched fields, including stale bytes."""
        if (type(sid) is not int or not 0 <= sid < 14 or type(previous) is not bytes
                or len(previous) != 8 or type(payload) is not bytes):
            raise ValueError('invalid PMIC identification')
        poll = cls.replay_adsp_spmi_chunk(before, samples, fallback_bit=fallback_bit)
        parts = (4, 3) if poll['data_copy_path'] else ()
        if len(payload) != sum(parts):
            raise ValueError('inconsistent SPMI copy length')
        model = payload[5] if parts else None
        accepted = model in (30, 31, 32, 38, 39, 41, 46, 47, 48, 49, 50, 71, 74, 76, 89, 90, 91)
        record = bytearray(previous)
        record[0] = 92
        step = 1
        if accepted:
            record[0] = min(model, 89)
            record[1:5] = payload[:4]
            step = record[5] = payload[6] or 2
            for i in range(min(step, 2)):
                record[6+i] = sid + i
        return dict(record=bytes(record), copies=parts, next_sid=(sid + step) & 0xff, counted=accepted,
                    bounded=accepted and step <= 2 and sid + step <= 14, poll=poll,
                    fresh_verified=False, release_allowed=False)

    @staticmethod
    def replay_wls_interleaving(events, *, remaining):
        """Two synthetic workers share .data+0x4900. Assume enqueue succeeds on each retry."""
        if type(events) is not tuple or type(remaining) is not int or not 0 <= remaining <= 3000:
            raise ValueError('invalid retry snapshot')
        loaded = {}
        finished = set()
        queued = []
        stale = False
        for item in events:
            if type(item) is not tuple or len(item) != 2:
                raise ValueError('invalid worker event')
            worker, action = item
            if worker not in ('a', 'b') or worker in finished:
                raise ValueError('invalid worker')
            if action == 'read' and worker not in loaded:
                loaded[worker] = remaining
                continue
            if action == 'success' and worker not in loaded:
                remaining = 0
            elif action == 'commit' and worker in loaded:
                old = loaded.pop(worker)
                stale |= old != remaining
                remaining = max(0, old - 1)
                if old:
                    queued.append(worker)
            else:
                raise ValueError('invalid retry order')
            finished.add(worker)
        return dict(remaining=remaining, queued=tuple(queued), stale_store=stale,
                    in_flight=tuple(loaded), serialized_verified=False, release_allowed=False)

    @classmethod
    def replay_profile_request(cls, previous, flags, **attachment):
        """b3+6d68 request only. Assume a matching record and an unmodified profile table."""
        if type(flags) is not int or not 0 <= flags <= 0xffffffff or 'source_override' in attachment:
            raise ValueError('invalid profile request')
        profile = 6 if flags & 128 else 5
        state = cls.replay_profile_replace(previous, profile, **attachment)
        return dict(state, requested_profile=profile, replacement_verified=False)

    @classmethod
    def replay_profile_replace(cls, previous, profile, *, source_override=None, **attachment):
        """Follow the b3+3f60 path with a stable source through the copy at b3+5d54."""
        defaults = cls.PROFILE_SELECTORS
        if type(profile) is not int or not 0 <= profile < len(defaults):
            raise ValueError('invalid QDI profile')
        source = defaults[profile] if source_override is None else source_override
        state = cls.replay_thread_attach(previous_byte=previous, source_byte=source, **attachment)
        return dict(state, profile_address=0xfe010f18 + 64*profile,
                    reference_order=('drop_old', 'publish', 'copy_selector', 'retain_new')
                    if state['attached'] else (), old_reclaimed_verified=False)

    @staticmethod
    def replay_method61(*, method44_word, method83_status):
        """Candidate b9 service only. None means method 44 left the sentinel untouched."""
        if ((method44_word is not None and (type(method44_word) is not int or not 0 <= method44_word < 2**32))
                or type(method83_status) is not int or not -(2**31) <= method83_status < 2**31):
            raise ValueError('invalid QDI result')
        status = -1 if method83_status < 0 else 0
        return dict(copy_source=0xffffffff if method44_word is None else method44_word,
                    copy_size=4, status=status, retry=status < 0,
                    delivery_verified=False, dispatch_verified=False, release_allowed=False)

    @classmethod
    def replay_usb_broadcast(cls, attribute, *, devpath, outcome, broadcast, delayed_add=False):
        """One broadcast per event. A zero result cannot establish ueventd receipt."""
        attempts = cls.replay_usb_probe(attribute, devpath=devpath, outcome=outcome, delayed_add=delayed_add)
        if (type(broadcast) is not tuple or len(broadcast) != len(attempts)
                or any(type(x) is not int or not -4095 <= x <= 0 for x in broadcast)):
            raise ValueError('invalid USB broadcast results')
        return dict(returned=tuple(0 if x in (-3, -105) else x for x in broadcast),
                    suppressed=tuple(x in (-3, -105) for x in broadcast),
                    cleanup_requested=outcome in ('group_error', 'removed'),
                    modes_if_received=tuple(row['mode'] for row in attempts),
                    delivery_verified=False, access_verified=False, release_allowed=False)

    @staticmethod
    def replay_spmi_start(*, attach_ok, open_ok, initialized, sample=None):
        """One candidate PMIC row. Assume earlier gates pass and the read reports full data."""
        if (any(type(v) is not bool for v in (attach_ok, initialized))
                or (attach_ok and type(open_ok) is not bool) or (not attach_ok and open_ok is not None)
                or (sample is not None and (not open_ok or initialized
                                            or type(sample) is not bytes or len(sample) != 7))):
            raise ValueError('invalid pre-scan SPMI state')
        scan = bool(open_ok) and not initialized
        return dict(setup_status=0 if open_ok else 512, scan=scan, address=0x100 if scan else None,
                    raw_model=sample[5] if sample is not None else None,
                    binding_verified=False, release_allowed=False)

    @staticmethod
    def replay_wls_budget(events):
        """Serial snapshots of one loaded module. A fresh probe does not reload .data."""
        if type(events) is not tuple:
            raise ValueError('invalid retry history')
        budget = 3000
        pending = False
        for event in events:
            if event == 'probe' and not pending:
                pending = True
            elif event == 'failure' and pending:
                pending = budget > 0
                budget = max(0, budget - 1)
            elif event == 'success' and pending:
                pending = False
                budget = 0
            else:
                raise ValueError('invalid wireless producer sequence')
        return dict(remaining=budget, pending=pending, drain_verified=False, release_allowed=False)

    @classmethod
    def replay_usb_probe(cls, attribute, *, devpath, outcome, delayed_add=False):
        """Model event handling time separately from the kernel emission order."""
        if (outcome not in ('probe_error', 'group_error', 'bound', 'removed')
                or type(delayed_add) is not bool):
            raise ValueError('invalid platform probe')
        bound = outcome in ('bound', 'removed')
        # In the removed case assume both events are processed after group removal.
        return cls.replay_usb_platform(attribute, devpath=devpath, present_at_add=delayed_add and outcome == 'bound',
                                       bound=bound, present_at_bind=outcome == 'bound')

    @staticmethod
    def replay_thread_attach(*, handle, stored, last_index, active, owner, old_parent, new_parent,
                             previous_byte, source_byte):
        """b3+3f60 after the caller flag check, assuming a valid thread handle under lock."""
        if (any(type(x) is not int or not 0 <= x <= 0xffffffff
                for x in (handle, stored, owner, old_parent, new_parent))
                or any(type(x) is not int or not 0 <= x <= 255 for x in (previous_byte, source_byte))
                or type(last_index) is not int or not 0 <= last_index <= 127 or type(active) is not bool):
            raise ValueError('invalid object attachment')
        index = (handle - 1) & 127
        found = index <= last_index and handle == stored and active
        attached = found and old_parent == new_parent == owner
        return dict(object_offset=index * 184 if found else None, attached=attached,
                    inherited=source_byte if attached else previous_byte,
                    trap_identity_verified=False, release_allowed=False)

    @staticmethod
    def replay_lpm_startup(vooc_status, *, source_ready, statuses, pointers):
        """Assume the intermediate startup checks succeed. No prior pointer survives b25f0."""
        if (type(vooc_status) is not int or not 0 <= vooc_status <= 0xffff
                or type(source_ready) is not bool or type(statuses) is not tuple
                or type(pointers) is not tuple or len(statuses) != 4 or len(pointers) != 4
                or any(type(x) is not int or not 0 <= x <= 0xffff for x in statuses)
                or any(type(x) is not bool for x in pointers)):
            raise ValueError('invalid configuration trace')
        parsed = vooc_status == 0 and source_ready
        status = None
        if vooc_status == 0:
            status = 512
            if parsed and all(pointers):
                status = statuses[0] | statuses[1] | statuses[2] | statuses[3]
        return dict(reset=vooc_status == 0, selectors=(0, 1, 2, 3) if parsed else (),
                    config_status=status, selector3_available=parsed and pointers[2] and pointers[3],
                    reaches_success_branch=status == 0, binding_verified=False, release_allowed=False)

    @staticmethod
    def replay_wls_retry(events):
        """Model one system_wq retry. A synchronous drain is a hypothetical host barrier."""
        if type(events) is not tuple:
            raise ValueError('invalid wireless trace')
        state = 'running'
        stopped = private_destroyed = freed = blocked = False
        for event in events:
            if event == 'retry' and state == 'running' and not freed:
                state = 'idle' if stopped else 'queued'
            elif event == 'stop' and not stopped and not freed:
                stopped = True
            elif event == 'cancel_sync' and stopped and not freed and state != 'drained':
                state = 'drained'
            elif event == 'free_holder' and not freed:
                freed = True
            elif event == 'destroy_private' and freed and not private_destroyed:
                private_destroyed = True
            elif event == 'dispatch' and state == 'queued':
                blocked = freed
                state = 'rejected' if blocked else 'running'
            elif event == 'use_holder' and state == 'running':
                blocked = freed
                if blocked:
                    state = 'rejected'
            else:
                raise ValueError('invalid wireless retry order')
        return dict(system_work=state, private_destroyed=private_destroyed, blocked=blocked,
                    drain_verified=False, release_allowed=False)

    @classmethod
    def replay_usb_platform(cls, attribute, *, devpath, present_at_add, bound, present_at_bind):
        """Assume both permissions calls succeed if attempted. No event delivery inferred."""
        if (any(type(x) is not bool for x in (present_at_add, bound, present_at_bind))
                or (present_at_bind and not bound)):
            raise ValueError('invalid USB platform sequence')
        events = [('add', present_at_add)]
        if bound:
            events.append(('bind', present_at_bind))
        return tuple(cls.replay_usb_uevent(attribute, action=action, subsystem='platform', devpath=devpath,
                                           exists=exists, chown_ok=True, chmod_ok=True)
                     for action, exists in events)

    @classmethod
    def replay_trap_objects(cls, *, vector_ssr, inherited, **trap39):
        """Compare independent trap snapshots. The inherited byte is a copy, not a live pointer."""
        if (type(vector_ssr) is not int or not 0 <= vector_ssr <= 0xffffffff
                or type(inherited) is not int or not 0 <= inherited <= 255):
            raise ValueError('invalid trap vector')
        state = cls.replay_qrd_target(**trap39)
        vector = 0 if vector_ssr & (1 << 19) else inherited
        # b4+13bc may redirect again. Never infer the final handler from the initial slot.
        slots = (0xfe537a35, 0xfe0013bc, 0xfe0013bc)
        return dict(state, initial_slot=slots[vector] if vector < len(slots) else None,
                    vector_verified=False, cleanup_verified=False)

    @classmethod
    def replay_lpm_scan(cls, records, *, port, configured, worker_ordinal=None, copy_ok=True):
        """Pinned LPM configuration, assuming a successful parse and thread creation for port 0."""
        if (type(port) is not int or not 0 <= port < 4 or type(copy_ok) is not bool
                or type(configured) is not int or not 0 <= configured <= 255
                or (worker_ordinal is not None and (port != 0 or type(worker_ordinal) is not int
                                                   or not 0 <= worker_ordinal <= 255))):
            raise ValueError('invalid LPM port or worker ordinal')
        # en-pan is not a creation guard. The launch gate checks port-idx itself.
        ordinal = port if worker_ordinal is None else worker_ordinal
        scan = cls.replay_pmic_ordinal(records, ordinal, configured=configured, copy_ok=copy_ok) if port == 0 else None
        return dict(port_idx=port, launch_status=0 if port == 0 else 515,
                    argument_changed=ordinal != port, scan=scan, binding_verified=False, release_allowed=False)

    @staticmethod
    def replay_vooc_registration(entries):
        """Host monitor for overlapping scan attempts, without assuming a firmware mutex."""
        if type(entries) is not tuple:
            raise ValueError('invalid scan history')
        running = set()
        ready = overlap = False
        skipped = 0
        for step in entries:
            if type(step) is not tuple or len(step) != 2 or type(step[1]) is not int or step[1] < 0:
                raise ValueError('invalid scan step')
            event, token = step
            if event == 'begin' and token not in running:
                if ready:
                    skipped += 1
                else:
                    overlap |= bool(running)
                    running.add(token)
            elif event in ('publish', 'fail') and token in running:
                running.remove(token)
                ready |= event == 'publish'
            else:
                raise ValueError('invalid scan order')
        return dict(ready=ready, overlap=overlap, skipped=skipped, pending=len(running),
                    mutex_verified=False, release_allowed=False)

    @staticmethod
    def replay_vooc_publication(prior_sid, new_sid, *, phase):
        """Simulate a registered +28 model being detached and registered again."""
        if (any(type(v) is not int or not 0 <= v <= 255 for v in (prior_sid, new_sid))
                or phase not in ('detached', 'table', 'selector', 'active')):
            raise ValueError('invalid VOOC publication')
        visible = phase != 'detached'
        sid = prior_sid if phase in ('detached', 'table') else new_sid
        # The dispatcher reads +4 without testing +0. An incomplete entry stays blocked here.
        return dict(table_visible=visible, selector=sid, active=phase == 'active',
                    partial=visible and phase != 'active', synchronized=False, release_allowed=False)

    @staticmethod
    def replay_vooc_observation(expected, reads, *, sources):
        """Two writes and 13 reads, each tagged by the host with (SID, lifetime, request)."""
        if (type(sources) is not tuple or len(sources) != 15 or
                any(type(t) is not tuple or len(t) != 3 or
                    any(type(x) is not int or x < 0 for x in t) or t[0] > 255 for t in sources)):
            raise ValueError('invalid VOOC provenance')
        row = WaffleHal.replay_vooc_dump(expected, reads)
        return dict(row, same_source=len(set(sources)) == 1, hardware_verified=False)

    @staticmethod
    def replay_vooc_dump(expected, reads):
        """First 13 sequential byte reads of the +92 dump, in address order."""
        if (type(expected) is not int or not 0 <= expected < 1024
                or type(reads) is not tuple or len(reads) != 13):
            raise ValueError('invalid VOOC dump')
        status = 0
        for entry in reads:
            if (type(entry) is not tuple or len(entry) != 2
                    or any(type(x) is not int for x in entry)
                    or not 0 <= entry[0] <= 65535 or not 0 <= entry[1] <= 255):
                raise ValueError('invalid VOOC dump entry')
            status |= entry[0]
        observed = None if status else ((reads[1][1] & 3) << 8) | reads[2][1]
        return dict(prefix_status=status, observed=observed, matches=observed == expected,
                    atomic_snapshot=False, generation_verified=False,
                    input_feedback=False, release_allowed=False)

    @staticmethod
    def replay_vooc_soc(source, value=None):
        """Valid output pointer and a stable gauge object on the read paths."""
        if source == 'uninitialized' and value is None:
            scaled = 5000
        elif source in ('cache', 'sample') and type(value) is int and 0 <= value <= 65535:
            scaled = (100 * (min(value, 100) if source == 'sample' else value)) & 65535
        else:
            raise ValueError('invalid VOOC gauge result')
        return dict(scaled_soc=scaled, read_error=source == 'cache', fresh=source == 'sample',
                    input_feedback=False, release_allowed=False)

    @staticmethod
    def replay_smem_peer(capacity, cursor, snapshot, latest, consumed):
        """Eight-byte commands only. No overwritten data or second lap."""
        if (type(capacity) is not int or not 24 <= capacity <= 0xffffffff or capacity % 8
                or any(type(x) is not int or not 0 <= x < capacity or x % 8
                       for x in (cursor, snapshot, latest, consumed))):
            raise ValueError('invalid SMEM cursor')
        batch = (snapshot - cursor) % capacity
        trailing = (latest - snapshot) % capacity
        if consumed > batch or batch + trailing > capacity - 16:
            raise ValueError('invalid SMEM batch')
        published = snapshot if consumed == batch else cursor
        return dict(local_cursor=(cursor + consumed) % capacity, published_cursor=published,
                    tx_available=capacity - 16 - (latest - published) % capacity,
                    delivery_verified=False, release_allowed=False)

    @staticmethod
    def replay_close_window(count, early, *, owner_match, intervening_clear=False, before_clear=0):
        """Inject notifications after the nonzero count check and during a successful wake."""
        if (any(type(n) is not int or n < 0 for n in (count, early, before_clear))
                or not 0 < count <= 0xffffffff or early + before_clear > count
                or type(owner_match) is not bool or type(intervening_clear) is not bool):
            raise ValueError('invalid close window')
        # The b15 atomic OR is persistent. Only inject a clear after publication.
        if intervening_clear and not early:
            raise ValueError('no early signal to clear')
        woke = owner_match and not intervening_clear and early > 0
        if before_clear and not woke:
            raise ValueError('no signal to clear')
        remaining = count - early - before_clear
        return dict(remaining=remaining, owner_fault=not owner_match,
                    rechecked=woke, missed_wake_candidate=owner_match and not woke and remaining == 0,
                    release_allowed=False)

    @staticmethod
    def replay_glink_reset(service, channel, *, before, after, channel_bits):
        """Live, separately allocated service and channel context, first event handles."""
        if (any(type(v) is not int or not 0 <= v <= 0xffffffff for v in
                (service, channel, before, after, channel_bits))
                or not service or not channel or service % 4 or channel % 4
                or max(service + 280, channel + 272) > 1 << 32
                or (service < channel + 272 and channel < service + 280)):
            raise ValueError('invalid GLINK live allocations')
        return dict(service_handle=service + 104 + 8, channel_handle=channel + 24 + 8,
                    discarded=before, service_bits=after, channel_bits=channel_bits,
                    recheck_possible=bool(after & 1), release_allowed=False)

    @staticmethod
    def replay_glink_provision(results):
        """RTR event zero, six 512-byte buffers. Assume no concurrent consumption."""
        if (type(results) is not tuple or len(results) != 6 or
                any(type(v) is not int or not 0 <= v <= 255 for v in results)):
            raise ValueError('invalid GLINK provisioning results')
        queued = next((i for i, status in enumerate(results) if status), 6)
        return dict(flag_set=True, queued=queued, attempted=min(6, queued + 1),
                    complete=queued == 6, delivery_verified=False, release_allowed=False)

    @classmethod
    def replay_glink_partial_close(cls, results, delivered, *, submission_failed=False):
        """Post a prefix without concurrent RX, then deliver a subset before state 1."""
        count = cls.replay_glink_provision(results)['queued']
        if (type(submission_failed) is not bool or (submission_failed and count == 6)
                or type(delivered) is not tuple or any(type(i) is not int or not 0 <= i < count for i in delivered)
                or len(set(delivered)) != len(delivered)):
            raise ValueError('invalid GLINK delivery subset')
        trace = tuple(('post', i) for i in range(count)) + tuple(('event_1', i) for i in delivered)
        row = cls.replay_glink_client(trace + (('disconnect', 0),))
        return dict(row, failed_post_free=count if submission_failed else None,
                    error_trap=39 if row['error_path'] else None, drain_verified=False)

    @classmethod
    def replay_glink_trap39(cls, results, delivered, *, flag, target, context, index):
        """Assume b4 vector +0x1408. Never treat an ELR change as a completed close."""
        close = cls.replay_glink_partial_close(results, delivered)
        if close['error_trap'] != 39:
            raise ValueError('no outstanding GLINK delivery')
        trap = cls.replay_qrd_trap39(flag=flag, target=target, context=context, index=index)
        return dict(close, trap=trap, vector_verified=False)

    @staticmethod
    def replay_glink_reuse(events):
        """Single synthetic address. Generation tags belong only to the host monitor."""
        if type(events) is not tuple:
            raise ValueError('invalid GLINK reuse trace')
        generation = 0
        live = released = signaled = False
        retired_pending = False
        pending = None
        rejected = 0
        for action in events:
            if action == 'allocate' and not live:
                generation += 1
                live, released, signaled = True, False, False
            elif action == 'capture' and live and not released and pending is None:
                pending = generation
            elif action == 'reset' and live and not released:
                signaled = False
            elif action == 'cleanup_return' and live and not released:
                released = True
            elif action == 'free' and live and released:
                retired_pending |= pending == generation
                live = signaled = False
            elif action == 'notify' and pending is not None:
                if live and not released and pending == generation:
                    signaled = True
                else:
                    rejected += 1
                pending = None
            else:
                raise ValueError('out-of-order GLINK reuse')
        return dict(generation=generation, signaled=signaled, rejected=rejected,
                    pending=pending, retired_pending=retired_pending, remote_generation_verified=False,
                    release_allowed=False)

    @staticmethod
    def _qdi_route(client, dispatch_limit):
        """The signed dispatch comparison uses r1 independently of the method in r2."""
        if (type(client) is not int or not 0 <= client < 1 << 31 or type(dispatch_limit) is not int
                or not -(1 << 31) <= dispatch_limit < 1 << 31):
            raise ValueError('invalid QDI open')
        return 'trap2' if client > dispatch_limit else 'table_lookup'

    @classmethod
    def replay_qdi_open(cls, client, dispatch_limit):
        return dict(method=80, route=cls._qdi_route(client, dispatch_limit),
                    thread_verified=False, serialized_verified=False, release_allowed=False)

    @staticmethod
    def replay_qdi_client3(*, published, limit, populated, replaced):
        """Model the ungrouped client after each publication step, assuming no removal."""
        if (any(type(x) is not bool for x in (published, populated, replaced))
                or type(limit) is not int or not 0 <= limit <= 0x7fffffff
                or (populated and (not published or limit < 4)) or (replaced and not populated)):
            raise ValueError('invalid QDI publication')
        row = WaffleHal.replay_qdi_open(3, 0x7fffffff if published else -1)
        stage = ('trap2' if not published else 'out_of_range' if limit < 3 else
                 'empty' if not populated else 'b15_5d0c' if replaced else 'initial_method')
        method = 'b15_5d0c' if replaced else 'b9_df5c'
        return dict(row, stage=stage, method_entry=method if populated else None,
                    trap_provider_verified=False)

    @staticmethod
    def replay_qdi_trap2(handle, *, enabled, registered, caller_group, group_limit, slot_limit, occupied):
        """Conditional b4+0x1640 path through b15+0x5ca4 and the slot-2 entry."""
        if (any(type(x) is not bool for x in (enabled, registered, occupied)) or
                any(type(x) is not int or not 0 <= x <= hi for x, hi in
                    ((handle, 0xffffffff), (caller_group, 255), (group_limit, 255), (slot_limit, 65535)))):
            raise ValueError('invalid trap 2 context')
        group, slot = (handle >> 16) & 255, handle & 65535
        if not enabled:
            stage = 'disabled'
        elif not registered:
            stage = 'unknown_target'
        elif group > group_limit:
            stage = 'group_limit'
        elif handle > 4 and group != caller_group:
            stage = 'caller_group'
        elif slot > slot_limit:
            stage = 'slot_limit'
        elif not occupied:
            stage = 'empty'
        else:
            stage = 'indirect_call'
        return dict(group=group, slot=slot, stage=stage, trap_provider_verified=False,
                    thread_verified=False, release_allowed=False)

    @staticmethod
    def replay_qdi_handle(local, *, namespace, enabled):
        """Model successful publication or failure in method 80, after dispatch."""
        if (type(namespace) is not int or not 1 <= namespace <= 255 or type(enabled) is not bool
                or type(local) is not tuple or len(local) != 2
                or any(type(v) is not int or not -1 <= v <= 65535 for v in local)):
            raise ValueError('invalid QDI allocation results')
        primary, fallback = local
        use_namespace = enabled and primary >= 0
        handle = (namespace << 16) + primary if use_namespace else fallback
        return dict(handle=handle, namespaced=use_namespace, published=handle >= 0,
                    thread_verified=False, release_allowed=False)

    @staticmethod
    def replay_wait_trap(pending, returned, *, mask, trap, status=0):
        """One any-bit wait iteration with a post-trap shared word."""
        if (any(type(n) is not int or not 0 <= n <= 0xffffffff for n in (pending, returned, mask))
                or not mask or type(trap) is not int or trap not in (42, 43) or type(status) is not int or status not in (0, 47)
                or (trap == 42 and returned != 0) or (trap == 43 and status)):
            raise ValueError('invalid blocked wait')
        # Trap 42 re-reads shared bits. Trap 43 merges its result using a locked retry.
        observed = pending | returned if trap == 43 else pending
        retry = status != 47 and not (observed & mask)
        return dict(bits=observed, retry=retry, waiter_mask=mask if retry else 0,
                    empty_result=not retry and not observed, release_allowed=False)

    @staticmethod
    def replay_diag_opens(handles, *, global_serialization):
        """Inject concurrent 265 requests, assuming at most one in flight per handle."""
        if (type(handles) is not tuple or type(global_serialization) is not bool
                or any(type(h) is not int or h < 0 for h in handles)
                or len(set(handles)) != len(handles)):
            raise ValueError('invalid diagnostic open set')
        count = len(handles)
        trace = ('op265',) * count if global_serialization else ('sample',) * count + ('publish',) * count
        return WaffleHal.replay_diag_server(trace, serialized=global_serialization)

    @staticmethod
    def replay_diag_server(events, *, serialized=False):
        """Split the flag load/store and the worker signal/flag clears."""
        if type(events) is not tuple or type(serialized) is not bool:
            raise ValueError('invalid diagnostic service trace')
        latched = ready = cleared = signal = False
        calls = coalesced = handled = samples = 0
        for action in events:
            if action in ('op265', 'sample'):
                if serialized and samples:
                    raise ValueError('producer already holds dispatch lock')
                if latched:
                    coalesced += 1
                    continue
                samples += 1
                if action == 'sample':
                    continue
                action = 'publish'
            if action == 'publish' and samples:
                samples -= 1
                latched = signal = True
                calls += 1
            elif action in ('bit7_clear', 'clear_signal') and signal and not (ready or cleared):
                signal = False
                cleared = action == 'clear_signal'
                if not cleared:
                    latched = False
                ready = not cleared
            elif action == 'reset_latch' and cleared:
                cleared = latched = False
                ready = True
            elif action == 'process' and ready:
                ready = False
                handled += 1
            else:
                raise ValueError('out-of-order diagnostic event')
        return dict(signal_calls=calls, coalesced=coalesced, latched=latched,
                    signal_pending=signal, unpublished=samples, clearing=cleared,
                    processing=ready, handled=handled, join_verified=False, release_allowed=False)

    @staticmethod
    def replay_platform_unbind(events, *, attribute_created, driver_match,
                               owner_match, policy_allows, dac_override=False):
        """A candidate store against a found device, with successful inner detach."""
        if (type(events) is not tuple or type(attribute_created) is not bool
                or any(type(v) is not bool for v in (driver_match, owner_match, dac_override, policy_allows))):
            raise ValueError('invalid independent unbind')
        invoked = attribute_created and driver_match and (owner_match or dac_override) and policy_allows
        trace = events + (('direct_platform_remove',) if invoked else ())
        return dict(WaffleHal.replay_usb_producer(trace), unbind_invoked=invoked,
                    access_verified=False)

    @classmethod
    def replay_usb_uevent(cls, attribute, *, action, subsystem, devpath, exists, chown_ok, chmod_ok):
        """Exact a600000.ssusb vendor rules. Match an alias but operate on the event path."""
        rule = cls.replay_usb_rule(attribute, uid_name='root', usb_group=False, applied=False)
        if (attribute == 'unbind' or any(type(x) is not bool for x in (exists, chown_ok, chmod_ok))
                or type(action) is not str or type(subsystem) is not str or type(devpath) is not str
                or not devpath.startswith('/devices/') or any(x in ('', '.', '..') for x in devpath.split('/')[1:])):
            raise ValueError('invalid USB uevent')
        alias = '/sys/bus/' + subsystem + '/devices/' + devpath.rsplit('/', 1)[1]
        match = action in ('add', 'bind', 'change', 'online') and alias == '/sys/bus/platform/devices/a600000.ssusb'
        attempt = match and exists
        # Init still reaches chmod after a failed chown on the reviewed path.
        return dict(matched=match, path='/sys' + devpath + '/' + attribute if match else None,
                    ownership_changed=attempt and chown_ok, mode=rule['mode'] if attempt and chmod_ok else None,
                    access_verified=False, release_allowed=False)

    @staticmethod
    def replay_usb_rule(attribute, *, uid_name, usb_group, applied):
        """Literal vendor DAC classes only. Do not infer a live match or a policy grant."""
        if (type(attribute) is not str or attribute not in ('mode', 'dynamic_disable', 'unbind')
                or type(uid_name) is not str or not uid_name or type(usb_group) is not bool
                or type(applied) is not bool):
            raise ValueError('invalid USB rule replay')
        owner, mode = {'mode': ('system', 0o660), 'dynamic_disable': ('root', 0o220),
                       'unbind': (None, None)}[attribute]
        permitted = None
        if applied and mode is not None:
            bit = 0o200 if uid_name == owner else 0o020 if usb_group else 0o002
            permitted = bool(mode & bit)
        return dict(owner=owner, mode=mode, dac_write=permitted, access_verified=False, release_allowed=False)

    @staticmethod
    def replay_unbind_path(events, *, fsuid, parent_search, file_allow, dac_override=False,
                           owner=0, mode=0o200, in_group=False):
        """Created and matched target, inject current DAC and effective search results."""
        if (type(fsuid) is not int or not 0 <= fsuid < 0xffffffff
                or type(owner) is not int or not 0 <= owner < 0xffffffff
                or type(mode) is not int or not 0 <= mode <= 0o777 or type(in_group) is not bool
                or type(parent_search) is not tuple or len(parent_search) != 5
                or any(type(allowed) is not bool for allowed in parent_search + (file_allow,))):
            raise ValueError('invalid unbind path assumptions')
        write_bit = 0o200 if fsuid == owner else 0o020 if in_group else 0o002
        return WaffleHal.replay_platform_unbind(events, attribute_created=True, driver_match=True,
                                               owner_match=bool(mode & write_bit),
                                               dac_override=dac_override,
                                               policy_allows=file_allow and all(parent_search))

    @staticmethod
    def replay_wls_cache(events):
        """RX holder at +0x1908, with a pointer cached by a worker before teardown."""
        if type(events) is not tuple:
            raise ValueError('invalid wireless cache trace')
        phase = 0
        cached = blocked = invoked = False
        for action in events:
            if phase < 3 and action == ('free_holder', 'clear_pointer', 'destroy_queue')[phase]:
                phase += 1
            elif action == 'load' and not (cached or blocked or invoked):
                cached = phase < 2
                blocked = phase != 0
            elif action == 'invoke' and cached and not (blocked or invoked):
                blocked = phase != 0
                invoked = not blocked
            else:
                raise ValueError('invalid wireless cache order')
        return dict(stale_field=phase == 1, cached=cached, blocked=blocked, invoked=invoked,
                    drain_verified=False, release_allowed=False)

    @staticmethod
    def replay_ic_registry(events):
        """One successful list removal. Cached pointers carry no assumed reference."""
        if type(events) is not tuple:
            raise ValueError('invalid IC registry trace')
        phase = 0
        cached = blocked = invoked = False
        for action in events:
            if phase < 3 and action == ('release_children', 'unlink', 'free')[phase]:
                phase += 1
            elif action == 'find' and not (cached or blocked or invoked):
                cached = phase < 2
                blocked = not cached
            elif action == 'invoke' and cached and not (blocked or invoked):
                blocked = phase != 0
                invoked = not blocked
            else:
                raise ValueError('invalid IC registry order')
        return dict(cached=cached, blocked=blocked, invoked=invoked, listed=phase < 2,
                    lifetime_verified=False, release_allowed=False)

    @staticmethod
    def replay_p9415_lookup(events, *, selector):
        """IC debug lookup followed by an indirect call with an injected owner lifetime."""
        if type(events) is not tuple or type(selector) is not int or selector not in (1, 129):
            raise ValueError('invalid P9415 selector')
        online = live = True
        pending = invoked = blocked = False
        for action in events:
            if action == 'lookup' and live and not pending and not invoked and not blocked:
                pending = selector == 1 or online
                blocked = not pending
            elif action == 'exit' and online and live:
                online = False
            elif action == 'owner_free' and live:
                live = False
            elif action == 'replace_owner' and live and pending:
                # The outer caller reloads the object after resolving the function.
                pending = False
                blocked = True
            elif action == 'invoke' and pending:
                pending = False
                invoked = live
                blocked = not live
            else:
                raise ValueError('invalid P9415 lookup order')
        return dict(pending=pending, invoked=invoked, blocked=blocked, expired=not live,
                    synchronization_verified=False, release_allowed=False)

    @staticmethod
    def replay_p9415_irqs(events):
        """One device. Track successful managed IRQ registrations in list order."""
        if type(events) is not tuple:
            raise ValueError('invalid P9415 IRQ trace')
        registered, freed = [], []
        disabled, queued, late = set(), set(), []
        removing = owner_freed = destroyed = published = False
        independent = set()
        pending_at_free = ()
        for event in events:
            if owner_freed:
                raise ValueError('P9415 work owner already freed')
            if event == 'owner_free' and freed:
                owner_freed = True
                pending_at_free = tuple(sorted(queued))
                continue
            if event == 'probe_publish' and not removing and len(registered) == 2 and not published:
                queued.add('connect')
                published = True
            elif event == 'destroy_record' and len(disabled) == 2 and not freed and not destroyed:
                destroyed = True
            elif event in ('ic_init', 'connect_check') and published:
                # Inject a still-reachable caller. Disabling IRQs alone cannot exclude it.
                queued.add('connect')
                if removing:
                    independent.add(event)
                if event == 'ic_init':
                    queued.add('event')
            elif not removing and event == 'register_event' and not registered:
                registered.append('event')
            elif not removing and event == 'register_connect' and registered == ['event']:
                registered.append('connect')
            elif event in ('queue_event', 'queue_connect'):
                irq = event[6:]
                if irq not in registered or irq in disabled:
                    raise ValueError('IRQ unavailable')
                queued.add(irq)
            elif event == 'disable_connect' and not removing and len(registered) == 2:
                removing = True
                disabled.add('connect')
            elif event == 'disable_event' and disabled == {'connect'}:
                disabled.add('event')
            elif (event == 'release_remaining' and not freed and registered
                  and (len(disabled) == 2 or not removing)):
                # Also covers failed probe with only the first action installed.
                removing = True
                while registered:
                    freed.append(registered.pop())
            elif event == 'connect_rearm_busy' and 'connect_resuming' in queued and 'ldo' in queued:
                queued.remove('connect_resuming')
            elif event == 'pending_ldo' and not removing and registered:
                queued.add('ldo')
            elif event == 'connect_cancel_ldo' and 'connect' in queued:
                queued.discard('ldo')
                queued.remove('connect')
                queued.add('connect_resuming')
            elif event == 'connect_rearm_ldo' and 'connect_resuming' in queued:
                queued.remove('connect_resuming')
                queued.add('ldo')
                if freed:
                    late.append('connect')
            elif event == 'pending_check' and not removing and registered:
                # Inject a pre-existing check independently of the IRQ handlers.
                queued.add('check')
            elif event in ('connect_queue_ldo', 'check_requeue'):
                source = 'connect' if event == 'connect_queue_ldo' else 'check'
                if source not in queued:
                    raise ValueError('no work to reschedule')
                queued.remove(source)
                queued.add('ldo' if source == 'connect' else 'check')
                if freed:
                    late.append(source)
            elif event in ('finish_event', 'finish_connect', 'finish_check', 'finish_ldo') and event[7:] in queued:
                if freed:
                    late.append(event[7:])
                queued.remove(event[7:])
            else:
                raise ValueError('out-of-order P9415 IRQ event')
        return dict(registered=tuple(registered), free_irq_calls=tuple(freed),
                    outstanding_work=tuple(sorted(queued)), post_free_work=tuple(late),
                    record_destroyed=destroyed, late_producers=tuple(sorted(independent)),
                    owner_freed=owner_freed, pending_at_free=pending_at_free,
                    object_lifetime_verified=False, release_allowed=False)

    @staticmethod
    def replay_usb_producer(events):
        """One bound native endpoint. RPMsg removal alone leaves the callback slot."""
        if type(events) is not tuple:
            raise ValueError('invalid USB producer trace')
        active = removed = waiting = cleared = unregistered = platform = False
        exposed = False
        for event in events:
            if event == 'enter' and not (active or waiting or cleared):
                active = True
            elif event in ('return', 'error_return') and active:
                active = False
            elif event == 'rpmsg_remove' and not removed:
                removed = True
            elif event == 'destroy_begin' and removed and not (waiting or cleared):
                waiting = True
            elif event == 'clear_slot' and waiting and not active:
                cleared, waiting = True, False
            elif event == 'unregister_return' and cleared and not unregistered:
                unregistered = True
            elif event == 'module_platform_remove' and unregistered and not platform:
                platform = True
            elif event == 'direct_platform_remove' and not platform:
                platform = True
                exposed = not cleared
            else:
                raise ValueError('out-of-order USB producer event')
        return dict(active=active, lock_contended=waiting and active, slot_cleared=cleared,
                    platform_started=platform, producer_exposed=exposed,
                    queued_frames_drained=False, release_allowed=False)

    @staticmethod
    def replay_p9415_release(events):
        """One managed IC record after successful registration."""
        if type(events) is not tuple:
            raise ValueError('invalid P9415 resource trace')
        origin = None
        registered = True
        callback = walked = False
        for action in events:
            if walked:
                raise ValueError('resource walk already finished')
            if action in ('remove_match', 'probe_error_match') and origin is None:
                origin = action
                registered = False
            elif action == 'release_remaining':
                callback = registered
                registered = False
                walked = True
            else:
                raise ValueError('invalid P9415 release transition')
        return dict(registered=registered, destroy_site=origin, release_callback=callback,
                    work_drain_verified=False, release_allowed=False)

    @staticmethod
    def replay_thread_wait(path, handle, status):
        """Selected b17 wait branches. No proven link to the TCPCI worker."""
        if (path not in ('type4', 'wrapper', 'list_state2', 'global')
                or type(handle) is not int or type(status) is not int):
            raise ValueError('invalid thread wait')
        skipped = path == 'type4' and handle in (-1, 0xffffffff)
        # 0x17f544 and 0x193390 proceed to cleanup without testing r0.
        normalized = path == 'wrapper' and status == 30
        return dict(attempted=not skipped, output_stored=not skipped and status == 0,
                    wrapper_status=(0 if normalized else status) if path == 'wrapper' else None,
                    cleanup_continues=path in ('type4', 'list_state2'),
                    tcpci_join_verified=False, release_allowed=False)

    @staticmethod
    def replay_rx_work(events):
        """Inject observed work transitions, including requeue during execution."""
        if type(events) is not tuple:
            raise ValueError('invalid wireless work trace')
        pending, running = set(), set()
        destroyed = unsubscribed = irq_disabled = resource_removed = False
        for event in events:
            if type(event) is not tuple or len(event) != 2:
                raise ValueError('invalid wireless work event')
            action, item = event
            if action == 'unsubscribe_rcu' and item == 'wireless' and not unsubscribed:
                unsubscribed = True
                continue
            if action == 'disable_irqs' and item == 'receiver' and not irq_disabled:
                irq_disabled = True
                continue
            if (action == 'devres_destroy_ok' and item == 'receiver'
                    and irq_disabled and not resource_removed):
                resource_removed = True
                continue
            if item not in ('state', 'update', 'flag_clear', 'ldo', 'event'):
                raise ValueError('unknown wireless work')
            if item == 'state' and destroyed:
                raise ValueError('private queue already destroyed')
            if action == 'queue' and item not in pending:
                pending.add(item)
            elif action == 'start' and item in pending and item not in running:
                pending.remove(item)
                running.add(item)
            elif action == 'finish' and item in running:
                running.remove(item)
            elif action == 'cancel' and item == 'flag_clear':
                pending.discard(item)
            elif action == 'sync_done' and item in ('update', 'state', 'ldo'):
                pending.discard(item)
                running.discard(item)
            elif action == 'destroy_done' and item == 'state' and item not in running:
                # A delayed timer need not have reached the private queue yet.
                destroyed = True
            else:
                raise ValueError('out-of-order wireless work event')
        return dict(pending=tuple(sorted(pending)), running=tuple(sorted(running)),
                    private_destroyed=destroyed, subscriber_grace_period=unsubscribed,
                    irqs_disabled=irq_disabled, devres_removed=resource_removed,
                    work_drain_verified=False, release_allowed=False)

    @staticmethod
    def replay_usb_rx_queue(events):
        """One worker and owner. A chained kick assumes the same-queue check passed.

        The drain window is the last active drain of destroy_workqueue.
        A late kick stops the trace before accessing a possibly retired queue.
        """
        if type(events) is not tuple:
            raise ValueError('invalid USB receive trace')
        queue, callbacks, seen = [], [], set()
        active = None
        passes = coalesced = empty_passes = 0
        pending = False
        unsignalled = set()
        lifecycle = 'live'
        rejected = late = None
        new_pass = True
        for event in events:
            if (type(event) is not tuple or len(event) != 2
                    or type(event[1]) is not int or event[1] < 0):
                raise ValueError('invalid USB receive event')
            action, token = event
            if rejected is not None or late is not None:
                raise ValueError('USB trace reached an unresolved queue access')
            if action == 'drain_begin' and token == 0 and lifecycle == 'live':
                lifecycle = 'draining'
                continue
            if (action == 'drain_end' and token == 0 and lifecycle == 'draining'
                    and not pending and active is None and new_pass):
                lifecycle = 'after_drain'
                continue
            if action == 'destroy_return' and token == 0 and lifecycle == 'after_drain' and not pending:
                lifecycle = 'destroyed'
                continue
            if action in ('enqueue', 'link') and token not in seen:
                seen.add(token)
                queue.append(token)
                unsignalled.add(token)
                if action == 'link':
                    continue
                action = 'kick'
            if action in ('kick', 'chained_kick') and token in unsignalled:
                unsignalled.remove(token)
                if lifecycle in ('after_drain', 'destroyed'):
                    late = token
                elif pending:
                    coalesced += 1
                elif lifecycle == 'draining' and action != 'chained_kick':
                    # Conditional on the same-queue test failing. Stop at BRK.
                    rejected = token
                else:
                    pending = True
            elif action == 'empty_pass' and token == 0 and pending and not queue and new_pass:
                pending = False
                passes += 1
                empty_passes += 1
                continue
            elif action == 'dispatch' and active is None and queue and queue[0] == token:
                if new_pass:
                    if not pending:
                        raise ValueError('no pending USB receive work')
                    pending = False
                    passes += 1
                active = token
                # x24 is saved before releasing the list lock.
                new_pass = len(queue) == 1
                callbacks.append((passes, token))
                continue
            elif action == 'finish' and active == token:
                queue.pop(0)
                active = None
                continue
            else:
                raise ValueError('out-of-order USB receive event')
        return dict(callbacks=tuple(callbacks), active=active, linked=tuple(queue),
                    pending=pending, coalesced=coalesced, empty_passes=empty_passes,
                    awaiting_kick=tuple(sorted(unsignalled)), lifecycle=lifecycle,
                    drain_rejection=rejected, late_submission=late,
                    generation_verified=False, release_allowed=False)

    @classmethod
    def replay_usb_debug_waits(cls, cache, events):
        """Serialize property-27 reads. Generation labels exist only in the test harness.

        Model callbacks entering before or after a new completion is initialized.
        A matched label is never evidence of a device-side generation check.
        """
        if (type(events) is not tuple or type(cache) is not tuple or len(cache) != 76
                or any(type(v) is not int or not 0 <= v <= 0xffffffff for v in cache)):
            raise ValueError('invalid USB history')
        generation = 0
        pending = error = False
        wakes, late_updates = [], []
        for event in events:
            if event == 'send' and not pending:
                generation += 1
                pending, error = True, False
            elif event == 'timeout' and pending:
                pending = False
            elif (type(event) is tuple and len(event) == 2 and type(event[0]) is int
                  and 0 <= event[0] <= generation):
                # Label zero denotes unrelated work using the same completion.
                source, packet = event
                row = cls.replay_usb_debug_reply(cache, packet, prior_error=error)
                cache, error = row['cache'], row['error']
                if row['updated'] == 27 and (not pending or source != generation):
                    late_updates.append(source)
                if pending and row['completed']:
                    wakes.append((generation, source, cache[27], error))
                    pending = False
            else:
                raise ValueError('out-of-order USB history')
        return dict(wakes=tuple(wakes), late_updates=tuple(late_updates), pending=pending,
                    cache=cache, fresh_verified=False, release_allowed=False)

    @staticmethod
    def replay_tcpci_worker(events):
        """One successful thread creation. Schedule parent and child independently.

        The parent's +25324 flag, worker cleanup and the request semaphore
        are three separate observations. A reset requires a positive sample.
        """
        if type(events) is not tuple:
            raise ValueError('invalid TCPCI worker trace')
        phase = 'created'
        published = flag = sampled = reset = False
        reset_phase = None
        for action in events:
            if action == 'publish' and not published:
                published = flag = True
            elif phase == 'created' and action in ('init_ok', 'init_failed'):
                phase = 'waiting' if action == 'init_ok' else 'returned'
            elif action == 'exit_signal' and phase == 'waiting':
                phase, flag = 'cleanup', False
            elif action == 'exit_call' and phase == 'cleanup':
                phase = 'exit_called'
            elif action == 'thread_service' and phase == 'exit_called':
                phase = 'thread_service'
            elif action == 'exit_trap' and phase == 'thread_service':
                phase = 'exit_trap'
            elif action == 'exit_returned' and phase == 'exit_trap':
                phase = 'self_loop'
            elif action == 'positive_poll' and not sampled:
                sampled = True
            elif action == 'reset' and sampled and not reset:
                reset, reset_phase = True, phase
            else:
                raise ValueError('out-of-order TCPCI worker event')
        return dict(phase=phase, flag=flag, reset_phase=reset_phase,
                    joined_verified=False, release_allowed=False)

    @staticmethod
    def replay_tcpci_cleanup(events):
        """One initialized semaphore. Each poll is an observation, never a host wait.

        A wait returning 47 rolls back the high half (waiter count). A post
        increments the low half, even if its request generation is unknown.
        """
        if type(events) is not tuple:
            raise ValueError('invalid TCPCI cleanup history')
        count, polls = 1, 0
        closing = sampled = reset = False
        for event in events:
            if event == 'post':
                # Conditional on the same storage remaining live. No generation check.
                count = min(65535, count + 1)
            elif reset:
                raise ValueError('cleanup already reset the semaphore')
            elif event == 'acquire' and count and not closing:
                count -= 1
            elif event == 'wait_47' and not count and not closing:
                continue
            elif event == 'cleanup' and not closing:
                closing = True
            elif event == 'poll' and closing and not sampled:
                polls += 1
                sampled = count >= 1
            elif event == 'reset' and sampled:
                count, reset, sampled = 1, True, False
            else:
                raise ValueError('out-of-order TCPCI cleanup event')
        return dict(tokens=count, polls=polls, waiting=closing and not (sampled or reset),
                    reset_pending=sampled, reset=reset, consumption_verified=False,
                    release_allowed=False)

    @staticmethod
    def replay_rx_dispatch(enabled, current, next_state, target):
        """Project the state worker's three indices onto the pinned 24-byte table."""
        if (type(enabled) is not bool or any(type(v) is not int or not 0 <= v < 12
                                            for v in (current, next_state, target))):
            raise ValueError('invalid RX state')
        slot = None
        if enabled:
            if current == target:
                slot = current * 24 + 8
            elif current == next_state:
                slot = current * 24 + 16
            else:
                slot = next_state * 24
        # These entries can reach the getter. Internal branches can skip it.
        return dict(slot=slot, current_reader={48: 'epp', 72: 'epp_plus', 96: 'fast'}.get(slot),
                    lifetime_verified=False, release_allowed=False)

    @staticmethod
    def replay_rx_override(events):
        """Single IC override (106 or 110), one reader and serialized list mutations.

        Model only a matching entry. A replace is a removal followed by a
        separate publish attempt. No raw pointer is dereferenced here.
        """
        if type(events) is not tuple:
            raise ValueError('invalid override history')
        current = reader = retiring = None
        generation = 0
        locked = validated = False
        first_stale = None
        for event in events:
            if event == 'publish' and retiring is None and current is None:
                generation += 1
                current = generation
            elif event == 'lookup' and current is not None and reader is None:
                reader, locked = current, True
            elif event == 'unlock' and locked:
                locked = False
            elif event == 'remove' and current is not None:
                retiring, current = current, None
            elif event == 'grace_free' and retiring is not None and not locked:
                retiring = None
            elif event == 'validate' and reader is not None and not locked and not validated:
                # The wrapper saves the same pointer across validation and item lookup.
                if reader not in (current, retiring):
                    first_stale = first_stale or event
                validated = True
            elif event == 'consume' and reader is not None and not locked:
                if reader not in (current, retiring):
                    first_stale = first_stale or event
                reader, validated = None, False
            elif event == 'validation_failed' and current is None and retiring is None:
                # Validation does not restore the old entry.
                continue
            else:
                raise ValueError('out-of-order override event')
        return dict(active=current, pending_free=retiring, stale_reader=first_stale is not None,
                    first_stale=first_stale,
                    hardware_verified=False, release_allowed=False)

    @staticmethod
    def replay_tcpci_wake(snapshot, before_clear=0):
        """One worker iteration. Inject concurrent ORs after the wait snapshot."""
        if (any(type(mask) is not int or not 0 <= mask <= 0xffffffff
                for mask in (snapshot, before_clear)) or not snapshot & 0x7fff):
            raise ValueError('invalid TCPCI wake')
        bit = snapshot & -snapshot
        return dict(selected=bit, pending=(snapshot | before_clear) & ~bit,
                    dispatch={1: 'exit', 2: 'request'}.get(bit, 'other'),
                    coalesced=bool(before_clear & bit), token_post_verified=False,
                    release_allowed=False)

    @staticmethod
    def replay_tcpci_writer(caller, value, *, target='stable', wait_status=0):
        """Inject a stable, initially absent or hypothetically lost signal object."""
        if (type(caller) is not int or caller not in (0x125760, 0x1426d8)
                or type(value) is not int or not 0 <= value <= (65535 if caller == 0x125760 else 0xffffffff)
                or target not in ('stable', 'absent', 'lost')
                or type(wait_status) is not int or wait_status not in (0, 47)
                or (target == 'absent' and wait_status)):
            raise ValueError('invalid TCPCI writer trace')
        signal_status = {'absent': None, 'lost': 521, 'stable': 0}[target]
        request = value if caller == 0x125760 else (value & 1023) * 10
        # b17 +0x12964c: unsigned multiply-high, then extract bits 4..10.
        encoded = ((request * 1374389535) >> 36) & 127
        return dict(request=request, wrapped=request >= 6400,
                    packet=bytes((133, 1, encoded)) if signal_status is not None else None,
                    wait_status=None if target == 'absent' else wait_status,
                    signal_status=signal_status, writer_status=0, consumed_verified=False,
                    hardware_trip_verified=False, release_allowed=False)

    @classmethod
    def replay_tcpci_133(cls, *, offset, payload, prior, model, handler_status):
        """Project a mode-1 packet onto byte 133 only, with its gate enabled.

        Assume successful per-byte locks and handler dispatch. A later packet
        can replace the byte before the pending mask is consumed.
        """
        if (type(offset) is not int or not 0 <= offset <= 255 or type(payload) is not bytes
                or type(prior) is not int or not 0 <= prior <= 255):
            raise ValueError('invalid TCPCI cache snapshot')
        valid = 1 <= len(payload) <= 31 and offset + len(payload) <= 256
        covers = valid and offset <= 133 < offset + len(payload)
        value = payload[133-offset] if covers else prior
        result = cls.replay_vbus_ocp(model=model, copied=value, handler_status=handler_status)
        return dict(bounds_error=0 if valid else 515, cached=value, sets_bit_11=covers,
                    handler=result if covers else None, generation_verified=False, release_allowed=False)

    @staticmethod
    def replay_pmic_bit_reader(model, *, status, byte):
        """b17 +0xe3270 with an injected initialized record and no table replacement."""
        bases = {32: 0x1500, 41: 0x1500, 46: 0x1500, 50: 0x2b00,
                 71: 0x2b00, 76: 0x2b00, 89: 0x2b00}
        if (type(model) is not int or model not in bases or type(status) is not int
                or not 0 <= status <= 65535 or (status != 0 and byte is not None)
                or (status == 0 and (type(byte) is not int or not 0 <= byte <= 255))):
            raise ValueError('invalid PMIC bit reader')
        return dict(address=bases[model] | 0x50, bit=None if status else byte & 1,
                    hardware_trip_verified=False, release_allowed=False)

    @staticmethod
    def replay_ocp_rmw(*, encoded, read_status, before, write_status):
        """One masked 0x2753 update. The only read here precedes the write."""
        def fits(x, limit):
            return type(x) is int and 0 <= x <= limit

        if (not fits(encoded, 255) or not fits(read_status, 65535)
                or (read_status == 0 and (not fits(before, 255) or not fits(write_status, 0xffffffff)))
                or (read_status != 0 and (before is not None or write_status is not None))):
            raise ValueError('invalid OCP masked write')
        # +0xa8568 truncates the lower-layer result before testing it.
        return dict(attempted_byte=None if read_status else (before & 0x88) | (encoded & 0x77),
                    status=read_status or (512 if write_status & 255 else 0), post_write_verified=False,
                    hardware_trip_verified=False, release_allowed=False)

    @classmethod
    def replay_rx106(cls, *, online, virtual_override=None, chip_override=None, transfer=None):
        """Two debug wrappers with a supported virtual function and bound child.

        Overrides are signed item-zero values after validation. 'invalid'
        denotes a failed data check and falls through to the selected method.
        """
        def valid(item):
            return (item is None or (type(item) is str and item == 'invalid')
                    or (type(item) is int and -(1 << 31) <= item < (1 << 31)))

        if type(online) is not bool or not all(map(valid, (virtual_override, chip_override))):
            raise ValueError('invalid RX override')
        if type(virtual_override) is int:
            source, status, output = 'virtual_override', 0, virtual_override
        elif not online:
            # Physical selector refuses function 106 before checking its override.
            source, status, output = 'offline', -524, None
        elif type(chip_override) is int:
            source, status, output = 'chip_override', 0, chip_override
        else:
            if type(transfer) is not tuple or not 1 <= len(transfer) <= 3:
                raise ValueError('missing P9415 transfer')
            row = cls.replay_p9415_iout(*transfer)
            return dict(row, source='i2c')
        if transfer is not None:
            raise ValueError('unreachable P9415 transfer')
        return dict(source=source, status=status, raw=None,
                    fallback=cls.replay_rx_update(status=status, written=output),
                    runtime_binding_verified=False, release_allowed=False)

    @classmethod
    def replay_p9415_iout(cls, address_result, read_result=None, data=None):
        """Two I2C transfer lengths for RX function 106. Preserve raw units."""
        def count(value):
            return type(value) is int and -(1 << 31) <= value <= 2

        if (not count(address_result) or (address_result == 2 and not count(read_result))
                or (address_result != 2 and read_result is not None)):
            raise ValueError('invalid P9415 transfer trace')
        last = read_result if address_result == 2 else address_result
        if ((last == 2 and (type(data) is not bytes or len(data) != 2))
                or (last != 2 and data is not None)):
            raise ValueError('invalid P9415 response')
        status = 0 if last == 2 else last if last < 0 else -5
        raw = int.from_bytes(data, 'little') if status == 0 else None
        return dict(status=status, raw=raw, fallback=cls.replay_rx_update(status=status, written=raw),
                    runtime_binding_verified=False, release_allowed=False)

    @staticmethod
    def replay_vbus_ocp(*, model, copied, handler_status):
        """Bit 11 handler with an injected table binding and final status.

        None means no byte was copied into the zeroed local. The copy
        helper's return does not control dispatch. The clear mask still
        depends on later processing before +0x15d44c.
        """
        methods = {32: None, 41: None, 46: None, 50: None,
                   71: 0xe1250, 76: 0xe1ae0, 89: 0xe1c60}
        if (type(model) is not int or model not in methods
                or copied is not None and (type(copied) is not int or not 0 <= copied <= 255)
                or type(handler_status) is not int or not 0 <= handler_status <= 65535):
            raise ValueError('invalid VBUS OCP dispatch')
        method = methods[model]
        return dict(request=((copied or 0) & 127) * 50, copy_observed=copied is not None,
                    method=method, write_candidate=(0x2753, 0x77) if method else None,
                    pending_clear_candidate=handler_status == 0,
                    hardware_trip_verified=False, independent_protection_verified=False,
                    release_allowed=False)

    @staticmethod
    def replay_usb_cleanup(*, sid, bound, status):
        """Initial b18 mode 1 only. Model the gate before the +208 lock reset.

        sid is the injected byte at record +1. status is the low halfword
        returned at +0x6a784, including errors before the bus request.
        """
        if (type(sid) is not int or not 0 <= sid <= 255 or type(bound) is not bool
                or type(status) is not int or not 0 <= status <= 65535):
            raise ValueError('invalid USB cleanup observation')
        candidate = bound and sid <= 13
        return dict(device=7, write_candidate=(sid, 0x2500 | 22, 255, 4) if candidate else None,
                    gate_passed=status == 0, lock_reset_verified=False,
                    teardown_excluded=False, hardware_write_verified=False, release_allowed=False)

    @classmethod
    def replay_usb_outer_lock(cls, events, loads, *, caller, lock_result=None):
        """Injected lock return on three selected paths reaching the USB method table."""
        if type(caller) is not int or caller not in (0x67b98, 0x79ef0, 0x67158):
            raise ValueError('unknown USB outer call')
        wrapped = caller != 0x67158
        if (wrapped and (type(lock_result) is not int or lock_result not in (0, 47))
                or not wrapped and lock_result is not None):
            raise ValueError('invalid USB lock observation')
        trace = cls.replay_usb_dispatch(events, loads)
        # The non-null helper overwrites the primitive's return with zero.
        # A zero also says nothing about locking in a concurrent teardown.
        return dict(trace, slot=116 if caller == 0x67b98 else 36,
                    lock_offset=208 if wrapped else None, helper_status=0 if wrapped else None,
                    masked_error=lock_result == 47, acquired=lock_result == 0,
                    ownership_unconfirmed=lock_result != 0, teardown_excluded=False)

    @staticmethod
    def replay_glink_close(local, peer, transport):
        """b9 +0x8f3fc with valid context. Method +20 needs a runtime binding."""
        if any(type(v) is not int or not 0 <= v <= 255 for v in (local, peer, transport)):
            raise ValueError('invalid GLINK close state')
        accepted = local in (2, 3)
        callback = accepted and (peer == 3 or transport != 2)
        return dict(accepted=accepted, entered_state_4=accepted,
                    dispatch=('callback_24' if callback else 'transport_20') if accepted else None,
                    abort_verified=False, release_allowed=False)

    @staticmethod
    def replay_glink_transport(method, channel, state):
        """Conditional +20 projections. A local submit cannot confirm remote closure."""
        if (type(method) is not int or method not in (0x947d8, 0x95cb0)
                or type(channel) is not int or not 0 <= channel <= 0xffff
                or type(state) is not int or not 0 <= state <= 255):
            raise ValueError('invalid GLINK transport snapshot')
        packed = method == 0x95cb0
        return dict(command=(channel << 16) | 3 if packed else None,
                    state_rejected=not packed and state not in (4, 5),
                    abort_verified=False, release_allowed=False)

    @staticmethod
    def replay_glink_client(events):
        """One channel of equal-sized 512-byte posts. Client events are observations.

        The reuse helper drops its lock for operation 259. On failure it
        searches the posted list by length, so the head may be a different token.
        """
        if type(events) is not tuple:
            raise ValueError('invalid GLINK client history')
        posted, delivered, seen = {}, set(), set()
        freed, rollbacks = [], []
        returning = None
        closed = blocked = False
        for event in events:
            if (type(event) is not tuple or len(event) != 2 or type(event[1]) is not int
                    or event[1] < 0 or closed or blocked):
                raise ValueError('invalid GLINK client event')
            action, token = event
            if action == 'post' and token not in seen:
                posted[token] = None
                seen.add(token)
            elif action in ('event_8', 'event_1') and token in posted:
                del posted[token]
                if action == 'event_8':
                    freed.append(token)
                else:
                    # Successful delivery with a configured receive callback.
                    delivered.add(token)
            elif action == 'reuse_begin' and token in delivered and returning is None:
                delivered.remove(token)
                posted[token] = None
                returning = token
            elif action in ('reuse_ok', 'reuse_failed') and returning == token:
                returning = None
                if action == 'reuse_failed':
                    victim = next(iter(posted), None)
                    if victim is not None:
                        del posted[victim]
                        freed.append(victim)
                    rollbacks.append((token, victim))
            elif action == 'disconnect' and token == 0 and returning is None:
                # Event 3, state 1 checks +92 before draining +80.
                if delivered:
                    blocked = True  # trap0(39), no assumed return or drain
                else:
                    freed.extend(posted)
                    posted.clear()
                    closed = True
            else:
                raise ValueError('out-of-order GLINK client event')
        return dict(returning=returning, rollbacks=tuple(rollbacks),
                    posted=tuple(posted), delivered=tuple(sorted(delivered)),
                    free_calls=tuple(freed), channel_free_called=closed,
                    error_path=blocked, release_allowed=False)

    @staticmethod
    def replay_dc_server(events):
        """One QDI channel, with host tokens for 32-byte RX records.

        Only completed operations are injected. Close moves the channel to
        the closing list before the transport returns. A callback can run
        while that call is outstanding. Client storage is tracked separately.
        """
        if type(events) is not tuple:
            raise ValueError('invalid GLINK server history')
        posted, linked, seen = set(), {}, set()
        # Only model posts on the +228 transport list. Record callbacks
        # are independent observations, even during transport teardown.
        envelopes = set()
        detached = set()
        aborted = []
        moved = False
        drained = None
        freed, returned, unresolved, retry_misses = [], [], [], []
        closing = released = waiting = False
        close_result = None
        for event in events:
            if (type(event) is not tuple or len(event) != 2 or type(event[1]) is not int
                    or event[1] < 0):
                raise ValueError('invalid GLINK server event')
            action, token = event
            if (action == 'detach_state_4' and token == 0 and closing and not released
                    and not moved and drained is None):
                # +144 installed. Move list +228 while locked, then dispatch unlocked.
                detached, envelopes = envelopes, set()
                moved = True
            elif action == 'abort_release' and token in detached and token not in posted:
                # +0x8fe9c follows the synchronous +144 callback for this envelope.
                detached.remove(token)
                aborted.append(token)
            elif action == 'transport_drain' and token == 0 and closing and drained is None:
                drained = tuple(sorted(envelopes))
                envelopes.clear()
            elif (action == 'event_8' and token in posted
                  and ((token in detached and detached <= posted) or (not moved and drained is not None))):
                posted.remove(token)
                freed.append(token)
            elif action == 'close_return' and waiting:
                waiting, close_result = False, token
            elif released:
                raise ValueError('retired GLINK channel')
            elif action in ('post', 'post_failed') and not closing and token not in seen:
                seen.add(token)
                if action == 'post':
                    posted.add(token)
                    envelopes.add(token)
                else:
                    freed.append(token)
            elif action == 'receive' and token in posted and token in envelopes:
                envelopes.remove(token)
                posted.remove(token)
                linked[token] = None  # insertion order follows the receive list
            elif action == 'retry_return' and token in unresolved:
                # Inject the same pointer without a fresh delivery. +136 no
                # longer contains it, so the lower routine is not re-entered.
                retry_misses.append(token)
            elif action == 'reuse_lower_miss' and token in linked:
                # QDI unlinks +136 before the lower +240 lookup can fail.
                del linked[token]
                returned.append(token)
                unresolved.append(token)
            elif (action in ('done', 'reuse', 'delivery_failed') and token in linked
                  and not (action == 'reuse' and (moved or drained is not None))):
                del linked[token]
                returned.append(token)
                if action == 'reuse':
                    posted.add(token)
                    envelopes.add(token)
                else:
                    freed.append(token)
            elif action in ('close', 'service_cleanup') and token == 0 and not closing:
                closing = waiting = True
                if action == 'service_cleanup':
                    # Final object cleanup walks active channels. It calls
                    # rx_done before freeing each linked record (+0x93d64).
                    returned.extend(linked)
                    freed.extend(linked)
                    linked.clear()
            elif action == 'state_1' and token == 0 and closing and not detached:
                # +0x92c30 drains only the +136 list, then drops +100.
                freed.extend(linked)
                linked.clear()
                released = True
            else:
                raise ValueError('out-of-order GLINK server event')
        return dict(detached=tuple(sorted(detached)), abort_releases=tuple(aborted),
                    drained_envelopes=drained, pending_envelopes=tuple(sorted(envelopes)),
                    posted_unaccounted=tuple(sorted(posted)), linked=tuple(linked),
                    free_calls=tuple(freed), return_calls=tuple(returned),
                    close_result=close_result, awaiting_close_return=waiting,
                    closing_count=int(closing and not released), channel_released=released,
                    unresolved_returns=tuple(unresolved), retry_misses=tuple(retry_misses),
                    client_buffers_verified=False, release_allowed=False)

    @staticmethod
    def replay_dc_worker(events):
        """Host tokens stand for requests. Observe a worker restart without assuming a join."""
        if type(events) is not tuple:
            raise ValueError('invalid GLINK worker trace')
        queue, live, processing, seen = [], set(), {}, set()
        discarded, overlap = [], False
        reset_pending, rejected, freed = [], [], []
        failed_starts = set()
        stopping, requested, exited, joined = set(), set(), set(), set()
        for event in events:
            if (type(event) is not tuple or len(event) != 2 or type(event[1]) is not int
                    or event[1] < 0):
                raise ValueError('invalid GLINK worker event')
            action, token = event
            if action in ('start', 'open_failed') and token not in seen:
                # 0xbd8f0 zeroes the 268-byte queue before client setup.
                reset_pending.extend(queue)  # no observed free for these copies
                discarded.extend(queue)
                queue.clear()
                seen.add(token)
                if action == 'open_failed':
                    # +0xbd9d0 attempts listener removal. No worker was created.
                    failed_starts.add(token)
                else:
                    live.add(token)
            elif action == 'enqueue':
                if len(queue) == 32:
                    rejected.append(token)  # capacity checked before allocation
                    discarded.append(token)
                else:
                    queue.append(token)
            elif (action == 'take' and token in live and token not in processing
                  and token not in stopping and queue):
                processing[token] = queue.pop(0)
                overlap |= len(processing) > 1
            elif action == 'finish' and token in processing:
                freed.append(processing.pop(token))  # normal +0xbd454 path
            elif action == 'stop_branch' and token in live and token not in processing and token not in stopping:
                # +0xbaee8 clears the running flag before cleanup and /os/thread 259.
                stopping.add(token)
            elif action == 'exit_request' and token in stopping and token not in requested:
                requested.add(token)  # /os/thread 259, not a completion
            elif action == 'exit' and token in live and token not in processing:
                requested.discard(token)
                # Explicit observations only. No join inferred from a cleared flag.
                live.remove(token)
                stopping.discard(token)
                exited.add(token)
            elif action == 'join' and token in exited and token not in joined:
                joined.add(token)
            else:
                raise ValueError('out-of-order GLINK worker event')
        return dict(queued=tuple(queue), processing=processing, discarded=tuple(discarded),
                    reset_without_free=tuple(reset_pending), full_before_alloc=tuple(rejected),
                    free_calls=tuple(freed), queue_reclamation_verified=False,
                    stopping=tuple(sorted(stopping)), exit_requested=tuple(sorted(requested)),
                    awaiting_join=tuple(sorted(exited - joined)),
                    listener_removal_attempts=tuple(sorted(failed_starts)),
                    host_joined=bool(joined) and seen - failed_starts == joined,
                    firmware_join_verified=False, producer_drain_verified=False,
                    overlapping_handlers=overlap, serialization_verified=False, release_allowed=False)

    @staticmethod
    def replay_aicl_generations(events):
        """Injected hardware ordering, with explicit source tags absent on the bus.

        A new trigger does not implicitly clear the previous status or result.
        An unobserved writer and a delayed latch are both possible in this model.
        """
        if type(events) is not tuple or not events:
            raise ValueError('missing AICL events')
        current = 0
        done = result = None
        reads = []
        for event in events:
            if (type(event) is not tuple or len(event) != 2 or type(event[1]) is not int
                    or event[1] < 0):
                raise ValueError('invalid AICL event')
            action, source = event
            if action == 'trigger' and source == current + 1:
                current = source
            elif action == 'clear' and current and source == current:
                done = None
            elif action in ('done', 'result') and source <= current:
                if action == 'done':
                    done = source
                else:
                    result = source
            elif action == 'read' and 0 < source <= current:
                reads.append(dict(request=source, done=done, result=result,
                                  same_generation=source == current == done == result))
            else:
                raise ValueError('out-of-order AICL event')
        return dict(reads=reads, freshness_verified=False, independent_protection_verified=False,
                    release_allowed=False)

    @staticmethod
    def replay_adc_attach_pass(children):
        """Five (attach status, handle present, post-attach error slot) rows.

        A nonzero status with a retained handle models +24 failure. Assume
        diagnostics return and successful allocation for all visited children.
        """
        if type(children) is not tuple or len(children) != 5:
            raise ValueError('invalid ADC child array')
        for row in children:
            if (type(row) is not tuple or len(row) != 3 or type(row[0]) is not int
                    or not -(1 << 31) <= row[0] < 1 << 31 or type(row[1]) is not bool
                    or (row[2] is not None and (type(row[2]) is not int
                        or row[2] not in (36, 44, 60) or not row[1]))):
                raise ValueError('invalid ADC child trace')
        active, retained, failed = [], [], []
        stopped = None
        for index, (status, present, slot) in enumerate(children):
            # 0x1aeb0 overwrites r17 on each iteration. A missing child may
            # therefore be hidden by the following successful attachment.
            if status or not present:
                failed.append(index)
            else:
                active.append(index)
            if not present:
                continue
            retained.append(index)
            if slot is not None:
                stopped = (index, slot)
                break
            status = 0  # 0x1af28, after +36 and +44 succeeded
        # A failed method has its own nonzero code, absent from this trace.
        return dict(enabled=tuple(active), retained=tuple(retained), failed=tuple(failed),
                    stopped=stopped, final_status=status if stopped is None else None,
                    ready_store=stopped is None and status == 0,
                    complete=not failed and stopped is None,
                    callback_drain_verified=False, release_allowed=False)

    @staticmethod
    def replay_iwls_poll(samples, *, trigger_status=0):
        """Separate enter_qph2_chg loop. Each tuple is (status, local byte).

        Bytes on failed reads are explicit test inputs, not valid measurements.
        No generation or initial clear of the hardware bit is assumed.
        """
        if (type(samples) is not tuple or not 1 <= len(samples) <= 20
                or type(trigger_status) is not int or not 0 <= trigger_status <= 65535):
            raise ValueError('invalid wireless AICL poll')
        combined = trigger_status
        done = False
        for sample in samples:
            if (done or type(sample) is not tuple or len(sample) != 2
                    or any(type(v) is not int for v in sample)
                    or not 0 <= sample[0] <= 65535 or not 0 <= sample[1] <= 255):
                raise ValueError('invalid wireless AICL sample')
            status, local = sample
            combined |= status
            # +76 writes the low bit even when its bus read returned an error.
            done = bool(local & 1)
        if not done and len(samples) < 20:
            raise ValueError('incomplete wireless AICL poll')
        return dict(status_argument=0x2c06, attempts=len(samples), combined_status=combined,
                    observed_bit=done, timeout_path=not done, continues=True,
                    clean_observation=done and combined == 0,
                    freshness_verified=False, independent_protection_verified=False,
                    release_allowed=False)

    @classmethod
    def replay_iwls_startup(cls, *, published, node1, write_status, trigger_status,
                            read_status, raw, node1_after):
        """Event 21 with the wireless sub flag held true and the device 7 object.

        The direct setter bypasses iwls_tot. Model a subsequent equal vote
        with no intervening update to the vote record, not to the hardware.
        """
        if (any(type(x) is not int or not 0 <= x <= 0xffffffff
                for x in (published, node1, node1_after))
                or any(type(x) is not int or not 0 <= x <= 65535
                       for x in (write_status, trigger_status, read_status))
                or (read_status != 0 and raw is not None)
                or (read_status == 0 and (type(raw) is not int or not 0 <= raw <= 255))):
            raise ValueError('invalid wireless startup trace')
        # 0x1ecfb0 returns without updating the zero-initialized local on error.
        result_status = read_status or (514 if raw > 100 else 0)
        local = 0 if result_status else raw * 50
        combined = write_status | trigger_status | result_status
        # The limit used by the node 4 update is a second node 1 lookup.
        # The clamped local and the accumulated status do not feed this call.
        return dict(write_argument=0x2a52, requested=node1, trigger_argument=0x2c50,
                    result_argument=0x2707, result_status=result_status,
                    log_value=local, clamped_local=min(local, node1),
                    result_ma=None if result_status else local,
                    combined_status=combined, node4_argument=node1_after, return_status=0,
                    repeated_vote=cls.replay_iwls_vote(published, published),
                    freshness_verified=False, independent_protection_verified=False,
                    release_allowed=False)

    @staticmethod
    def replay_wireless_icl(function, *, argument, mode=0):
        """Synthetic physical buck dispatch. Never serialize a write request."""
        if (type(function) is not int or function not in (235, 236)
                or type(argument) is not int or not 0 <= argument <= 0xffffffff
                or type(mode) is not int or not 0 <= mode <= 255):
            raise ValueError('invalid wireless ICL trace')
        # For the getter, argument is the prior output word. The virtual
        # wrapper zeroes it, but the physical stub leaves any caller's word intact.
        if function == 236:
            return dict(opcode=None, property=None, payload=None, status=0, output=argument,
                        fresh=False, release_allowed=False)
        opcode, prop = (768, 115) if mode == 1 else (53, 8)
        return dict(opcode=opcode, property=prop, payload=(argument * 1000) & 0xffffffff,
                    status=None, output=None, fresh=False, release_allowed=False)

    @staticmethod
    def replay_dc_buffer(replies):
        """Sequential use of one existing ADSP 24-byte reply allocation.

        Read branches replace word 4. Write acknowledgements leave it alone.
        Return diagnostic fields only, never a command or a transport packet.
        """
        if type(replies) is not tuple or not replies:
            raise ValueError('missing reply trace')
        rows = []
        value = origin = None
        for index, row in enumerate(replies):
            if (type(row) is not tuple or len(row) != 3 or type(row[0]) is not int
                    or row[0] not in (50, 51, 52, 53) or type(row[1]) is not int
                    or not 0 <= row[1] <= 0xffffffff
                    or (row[2] is None) != (row[0] in (51, 53))
                    or row[2] is not None and (type(row[2]) is not int or not 0 <= row[2] <= 0xffffffff)):
                raise ValueError('invalid reply record')
            opcode, prop, output = row
            if output is not None:
                value, origin = output, index
            rows.append(dict(opcode=opcode, property=prop, word16=value, written_by=origin,
                             dc_read=opcode == 52, stale_word=origin is not None and origin != index))
        return dict(rows=rows, serialization_verified=False, release_allowed=False)

    @staticmethod
    def replay_dc_reply(cache, *, requested, generation, packet=None, reply_generation=None,
                        connected=True):
        """One wireless getter with a cleared error flag and at most one DC reply.

        Generations come from the test harness only. The wire carries no such tag.
        """
        if (type(cache) is not tuple or len(cache) != 16
                or any(type(x) is not int or not 0 <= x <= 0xffffffff for x in cache)
                or type(requested) is not int or requested not in (1, 3, 6)
                or type(generation) is not int or generation < 0 or type(connected) is not bool
                or (packet is None) != (reply_generation is None)
                or (packet is not None and (not connected or type(packet) is not bytes
                    or type(reply_generation) is not int or reply_generation < 0
                    or not packet.startswith(struct.pack('<3I', 32778, 1, 52))))):
            raise ValueError('invalid DC reply trace')
        updated = None
        completed = False
        result = -110 if connected else 0
        if packet is not None and len(packet) == 24:
            index, value, error = struct.unpack_from('<3I', packet, 12)
            if error:
                completed, result = True, -61
            elif index < len(cache):
                updated = index
                cache = cache[:index] + (value,) + cache[index+1:]
                completed, result = True, 0
        # The shared completion permits a getter to observe an older cache cell.
        matched = updated == requested and reply_generation == generation
        # The class attribute prints the unscaled boost flag from cache[6].
        divisor = 1 if requested == 6 else 1000
        observed = cache[requested] // divisor if result == 0 else None
        return dict(cache=cache, updated=updated, completed=completed, transport_status=result,
                    getter_value=observed, candidate=observed if matched else None,
                    freshness_verified=False, release_allowed=False)

    @staticmethod
    def replay_slot28_load(caller, device):
        """Resolve the pointer cell, without assuming any two tables share a target."""
        bases = {0xc4fcc: (0x603d6c38, 12), 0xd31cc: (0x603d71c4, 12),
                 0xd405c: (0x603d724c, 8), 0xd6cf8: (0x603d72a4, 8)}
        if (type(caller) is not int or caller not in bases
                or type(device) is not int or not 0 <= device <= 10):
            raise ValueError('invalid slot 28 load')
        base, stride = bases[caller]
        cell = base + stride*device
        return dict(cell=cell, usb_cell=cell in range(0x603d6cbc, 0x603d6cbc+11*12, 12),
                    setter_verified=False, release_allowed=False)

    @classmethod
    def replay_dc8(cls, *, platform, gate, stored, address, raw, status):
        """Opcode 52, property 8. Model the zero-initialized output and outer status."""
        if (type(platform) is not int or not 0 <= platform <= 0xffffffff
                or type(gate) is not int or not 0 <= gate <= 0xffffffff
                or (stored is not None and (type(stored) is not int or not 0 <= stored <= 0xffffffff))
                or (address is not None and (type(address) is not int or address not in (0x1370, 0x2952)))
                or type(raw) is not int or not 0 <= raw <= 255
                or type(status) is not int or not 0 <= status <= 65535):
            raise ValueError('invalid DC property trace')
        # Only the platform 3 branch installs 0x49010. A nonzero word at
        # +2684 selects the cached array for this property.
        attempted = platform == 3 and gate == 0
        inner = 0 if platform == 3 else 514
        fresh = None
        if attempted:
            inner = 513 if address is None else status
            if inner == 0:
                config = cls.replay_icl_config(address, raw, read_ok=True, collapse_cached=False)
                fresh = stored = config['config_value'] * 1000
        return dict(attempted=attempted, inner_status=inner, reply_status=0,
                    reply_value=0 if inner else stored, stored=stored, fresh_config=fresh,
                    independent_protection_verified=False, release_allowed=False)

    @classmethod
    def replay_usb_dispatch(cls, events, loads):
        """Observe the runtime table at the three wrapper loads, without calling it."""
        history = cls.replay_usb_lifetime(events)['history']
        if (type(loads) is not tuple or len(loads) != 3
                or any(type(i) is not int or not 0 <= i < len(history) for i in loads)
                or not loads[0] <= loads[1] <= loads[2]):
            raise ValueError('invalid USB load positions')
        rows = [history[i] for i in loads]
        pointers = tuple(row['table_pointer'] for row in rows)
        stable = (all(row['active'] and not row['partial'] for row in rows)
                  and rows[0]['binding'] == rows[2]['binding'])
        return dict(pointers=pointers, same_binding=stable, method_verified=False,
                    teardown_caller_verified=False, release_allowed=False)

    @classmethod
    def replay_usb_lifetime(cls, events):
        """Compare firmware storage with HAL freshness across synthetic device 7 bindings."""
        if type(events) is not tuple or not events:
            raise ValueError('invalid USB lifetime')
        model = table = offset = None
        pointer = captured = None
        generation = 0
        active = False
        partial = False
        stored = {2024: None, 2692: None}
        fresh = {}
        history = []
        for event in events:
            if type(event) is not tuple or not event or type(event[0]) is not str:
                raise ValueError('invalid USB event')
            action = event[0]
            reply = None
            if action == 'bind' and len(event) == 2:
                scan = cls.replay_sdam_device(7, event[1])
                model = scan['model']
                table = scan['icl_argument']
                if table is None:
                    raise ValueError('unsupported USB binding')
                # The record holds a static table address, separate from the
                # register argument. Rebinding may publish the same address.
                row = {32: 0, 46: 0, 41: 1, 50: 2, 71: 3, 76: 4, 89: 4}[model]
                pointer = 0x602f5c20 + 124 * row
                generation += 1
                active = True
                partial = False
                fresh.clear()
                # Only these initialization branches explicitly set RAM +8.
                if model in (32, 41, 46, 50):
                    offset = 500 if model == 41 and event[1][2:4] != b'\x02\x02' else 0
            elif action == 'sdam_failed' and len(event) == 1:
                # Only model 76 matches both rows 2 and 17. A later returned
                # error leaves the USB table installed in this loop.
                if not active or model != 76 or history[-1]['action'] != 'bind':
                    raise ValueError('unexpected SDAM initialization failure')
                partial = True
                fresh.clear()
            elif action == 'capture' and len(event) == 1 and active and not partial:
                # Hypothetical external alias, not evidence of a firmware copy.
                captured = (generation, pointer)
            elif action == 'unbind' and len(event) == 1:
                if active:
                    table = pointer = None
                active = False
                partial = False
                fresh.clear()
            elif action == 'defaults' and len(event) == 1:
                # Assume the caller supplied the same context to the defaults helper.
                # Both helpers zero 60 bytes starting at +2660, including +2692.
                stored.update({2024: -1, 2692: 0})
                fresh.clear()
            elif action == 'dc8' and len(event) == 5:
                _, platform, gate, raw, status = event
                reply = cls.replay_dc8(platform=platform, gate=gate, raw=raw, status=status,
                                       address=table, stored=stored[2692])
                stored[2692] = reply['stored']
                if partial:
                    reply['fresh_config'] = None
                fresh.pop(2692, None)
                if reply['fresh_config'] is not None:
                    fresh[2692] = reply['fresh_config']
            elif action == 'read' and len(event) == 4:
                _, caller, raw, ok = event
                if (type(caller) is not int or caller not in cls._USB_CONFIG_DESTINATIONS
                        or type(raw) is not int or not 0 <= raw <= 255 or type(ok) is not bool):
                    raise ValueError('invalid configuration read')
                dest = cls._USB_CONFIG_DESTINATIONS[caller]
                fresh.pop(dest, None)
                if table is not None and ok:
                    sample = cls.replay_icl_config(table, raw, read_ok=True, collapse_cached=False)
                    fresh[dest] = stored[dest] = sample['config_value'] * 1000
            else:
                raise ValueError('invalid USB lifetime transition')
            # Keep firmware storage observable while quarantining samples
            # from incomplete device initialization until the next binding.
            if partial:
                fresh.clear()
            history.append(dict(action=action, active=active, partial=partial, binding=generation,
                                address=table, ram_offset=offset, table_pointer=pointer,
                                captured=captured, alias_current=active and not partial and
                                captured == (generation, pointer),
                                offset_known_for_binding=active and model in (32, 41, 46, 50),
                                stored=stored.copy(), fresh=fresh.copy(), dc8=reply))
        return dict(history=history, teardown_caller_verified=False,
                    independent_protection_verified=False, release_allowed=False)

    @classmethod
    def replay_device7_record(cls, records):
        """Inspect the 113-byte scan copy, following only populated base SIDs."""
        if type(records) is not bytes or len(records) != 113 or records[0] > 14:
            raise ValueError('invalid PMIC record copy')
        sid = 0
        found = None
        populated = 0
        while sid < 14:
            start = 1 + 8*sid
            model, *fields = records[start:start+8]
            if model in (0, 92):
                sid += 1
                continue
            if model not in (30, 31, 32, 38, 39, 41, 46, 47, 48, 49, 50, 71, 74, 76, 89):
                raise ValueError('invalid normalized PMIC model')
            count, base = fields[4:6]
            if not count or base != sid or sid + count > 255:
                raise ValueError('inconsistent PMIC base SID')
            populated += 1
            if sid == 7:
                found = (model, fields[3])
            sid += count
        if populated != records[0]:
            raise ValueError('inconsistent PMIC record count')
        # The copy holds normalized model codes. Raw codes 90 and 91 cannot
        # independently identify a model after the scan has mapped them to 89.
        model, revision = found or (None, None)
        return dict(model=model, revision=revision, icl_argument=cls._icl_address(model),
                    dcdc_revision=revision if revision in (1, 2) else None,
                    physical_model_verified=False, release_allowed=False)

    _USB_CONFIG_DESTINATIONS = {0x47868: 2024, 0x49324: 2692, 0x60184: 2024}

    @classmethod
    def replay_device7_cache(cls, records, *, caller, raw, read_ok, previous):
        """Distinguish the last stored word from a fresh slot +88 result."""
        destinations = cls._USB_CONFIG_DESTINATIONS
        if (type(caller) is not int or caller not in destinations
                or type(previous) is not int or not -1 <= previous <= 0xffffffff
                or type(read_ok) is not bool or type(raw) is not int or not 0 <= raw <= 255):
            raise ValueError('invalid USB configuration cache')
        address = cls.replay_device7_record(records)['icl_argument']
        value = None
        if address is not None:
            config = cls.replay_icl_config(address, raw, read_ok=read_ok,
                                           collapse_cached=False)['config_value']
            if config is not None:
                value = config * 1000
        return dict(destination=destinations[caller], fresh_config=value,
                    stored=previous if value is None else value,
                    effective_limit_ma=None, independent_protection_verified=False,
                    release_allowed=False)

    @classmethod
    def replay_irq_bitmap_check(cls, *, bit_set, old_target, new_target, claim_after):
        """Type 1 descriptor after lookup. The bitmap check ends before exchange."""
        if type(bit_set) is not bool:
            raise ValueError('invalid IRQ bitmap state')
        if bit_set:
            if claim_after is not None:
                raise ValueError('no exchange after bitmap rejection')
            cls.replay_qrd_publication(flags=1, target=old_target)
            return dict(removal_status=13, reuse=None, outer_lock_verified=False,
                        release_allowed=False)
        reuse = cls.replay_qrd_reuse(old_target=old_target, new_target=new_target,
                                     claim_after=claim_after)
        return dict(removal_status=0, reuse=reuse, outer_lock_verified=False,
                    release_allowed=False)

    @staticmethod
    def replay_irq_removal(selector, *, ufcs_results=()):
        """Trap 46 suboperation 1. Only UFCS close supplies a retry trace."""
        if (type(selector) is not int or selector not in (0, 1, 2)
                or type(ufcs_results) is not tuple or len(ufcs_results) > 3
                or any(type(v) is not int or not 0 <= v <= 0xffffffff for v in ufcs_results)
                or 0 in ufcs_results[:-1]):
            raise ValueError('invalid IRQ removal trace')
        return dict(handler=0xfe537c30 if selector < 2 else None,
                    ufcs_attempts=len(ufcs_results), ufcs_exhausted=len(ufcs_results) == 3
                    and ufcs_results[-1] != 0, spmi_retry_verified=False,
                    outer_lock_verified=False, release_allowed=False)

    @classmethod
    def replay_device7_limit(cls, identification, request, *, scan_ok, raw, read_ok,
                             ram_offset=None):
        """Replay candidate USB slots +28/+88 with synthetic scan and register bytes."""
        if (type(scan_ok) is not bool or type(read_ok) is not bool
                or type(request) is not int or not 0 <= request <= 0xffffffff
                or type(raw) is not int or not 0 <= raw <= 255
                or (ram_offset is not None and (type(ram_offset) is not int
                    or not 0 <= ram_offset <= 0xffffffff))):
            raise ValueError('invalid device 7 limit snapshot')
        scan = cls.replay_sdam_device(7, identification)
        model = scan['model'] if scan_ok else 92
        address = scan['icl_argument'] if scan_ok else None
        if ram_offset is not None and model not in (71, 76, 89):
            raise ValueError('unexpected device 7 offset')
        code = config = offset = None
        if address is not None:
            config = cls.replay_icl_config(address, raw, read_ok=read_ok,
                                           collapse_cached=False)['config_value']
            offset = 0
            if request > 1500:
                if model == 41:
                    # Descriptor +3/+4 are scan bytes 2 and 3.
                    offset = 0 if identification[2:4] == b'\x02\x02' else 500
                elif model in (71, 76, 89):
                    offset = ram_offset
            if offset is not None:
                adjusted = (request - offset) & 0xffffffff
                code = min(120, adjusted // 50)
        return dict(model=model, address=address, offset=offset, code=code,
                    wrapped=offset is not None and offset > request, config_value=config,
                    config_matches=None if config is None or code is None else config == code*50,
                    setter_caller_verified=False, effective_limit_ma=None,
                    independent_protection_verified=False, release_allowed=False)

    @staticmethod
    def replay_node9(previous, events, *, serialized=False):
        """One state 6 table with a bound callback. Inputs are already reduced signed votes."""
        if (type(previous) is not int or not -(1 << 31) <= previous < 1 << 31
                or type(events) is not tuple or type(serialized) is not bool):
            raise ValueError('invalid node 9 trace')
        current, enabled = previous, False
        pending, delivered = {}, []
        for event in events:
            if type(event) is not tuple or len(event) != 2:
                raise ValueError('invalid node 9 event')
            action, value = event
            if action == 'deliver' and type(value) is str and value in pending:
                delivered.append(pending.pop(value))
                continue
            if serialized and pending:
                raise ValueError('node 9 call still pending')
            if action == 'update' and type(value) is int and -(1 << 31) <= value < 1 << 31:
                if action in pending:
                    raise ValueError('update still pending')
                changed = current != value
                current = value
                if enabled and changed:
                    pending[action] = value
            elif action == 'enable' and type(value) is bool:
                enabled = value
            elif action == 'replay' and value is None and action not in pending:
                if enabled:
                    pending[action] = current
            elif action == 'reset' and value is None:
                current = 0
            else:
                raise ValueError('invalid node 9 order')
        return dict(current=current, enabled=enabled, pending=pending, delivered=delivered,
                    last_differs=bool(delivered) and delivered[-1] != current,
                    cross_thread_exclusion_verified=False, release_allowed=False)

    @classmethod
    def replay_adc_return(cls, events, *, child, notification, list_state, driver_refs=1,
                          storage_live=True):
        """One returning notification after a synthetic last child detach.

        The child directory establishes a method table only. The parent list
        lock can change independently while notification delivery is unlocked.
        """
        names = ('/vadc/pmk8550', '/vadc/pm8550b', '/vadc/smb1398_1',
                 '/vadc/smb1398_2', 'DALDEVICEID_VADCTM')
        if (type(child) is not int or not 0 <= child < len(names) or type(storage_live) is not bool
                or list_state not in ('live', 'held', 'removed', 'replaced')):
            raise ValueError('invalid ADC child or list state')
        table = 0x259ae8 if child == 4 else 0x259a9c
        state = cls.replay_adc_notify_detach(events, notification=notification,
                                            client_refs=1, device_refs=1, driver_refs=driver_refs,
                                            driver_active=True, table=table)
        # Do not follow a stale pointer or assume a contended lock was acquired.
        # Parent +264 can disappear before +216. Lock identity alone is
        # insufficient to validate the channel or request pool on return.
        resumed = list_state == 'live' and storage_live
        request = notification == 'request'
        return dict(state, child_name=names[child], table=table, live_binding_verified=False,
                    reacquire_site=0x1b20c if request else 0x1b39c,
                    after_lock=('recycle_request' if request else 'continue_listeners')
                               if resumed else None,
                    storage_live=storage_live, waiting=list_state == 'held',
                    stale_list=list_state in ('removed', 'replaced'))

    @classmethod
    def replay_adc_notify_detach(cls, events, *, notification, client_refs, device_refs,
                                 driver_refs, driver_active, table=0x259a9c):
        """Retire during a synthetic unlocked notification on a single ADC queue."""
        if notification not in ('request', 'listener'):
            raise ValueError('invalid ADC notification')
        state = cls.replay_physical_adc_detach(events, client_refs=client_refs,
                                              device_refs=device_refs, driver_refs=driver_refs,
                                              driver_active=driver_active, table=table)
        if state['in_flight'] != 1 or state['outcomes'] != ['attach', 'dispatch', 'detach']:
            raise ValueError('expected one pending dispatch')
        # 1b200 takes the list lock after notification. 1b398 reacquires it.
        return dict(state, released_offset=52 if notification == 'request' else 216,
                    resume_offset=216, detach_lock_cell=1613906240,
                    resume_requires_live_list=True, safe_to_destroy=False)

    @staticmethod
    def replay_spmi_channels(channels, *, sid, peripheral, owner, reserved=None, secondary=()):
        """Stable map words for one controller, followed by the secondary SID map."""
        if (type(channels) is not tuple or len(channels) > 1024
                or type(sid) is not int or not 0 <= sid < 16
                or type(peripheral) is not int or not 0 < peripheral < 256
                or type(owner) is not int or not 0 <= owner < 32
                or (reserved is not None and (type(reserved) is not int or not 0 <= reserved < 1024))):
            raise ValueError('invalid SPMI map')
        chain = []
        candidate = selected = None
        for index, pair in enumerate(channels):
            if (type(pair) is not tuple or len(pair) != 2 or
                    any(type(x) is not int or not 0 <= x <= 0xffffffff for x in pair)):
                raise ValueError('invalid SPMI channel')
            word, owner_word = pair
            if index == reserved or (word >> 8) & 255 != peripheral:
                continue
            chain.append(index)
            if selected is None and (word >> 16) & 15 == sid:
                # 2208c stores the index before comparing the owner.
                candidate = index
                if owner_word & 15 == owner:
                    selected = index
        if (type(secondary) is not tuple or len(secondary) > 65535
                or any(type(word) is not int or not 0 <= word <= 0xffffffff for word in secondary)):
            raise ValueError('invalid secondary SPMI map')
        # 21d90 walks the whole chain for each entry, ignoring owner. Keep the last hit.
        by_sid = {word >> 16 & 15: i & 1023 for i, word in enumerate(secondary)
                  if (word >> 8) & 255 == peripheral}
        secondary_hits = {index: by_sid[channels[index][0] >> 16 & 15] for index in chain
                          if channels[index][0] >> 16 & 15 in by_sid}
        # The primary lookup output is passed to both 220b8 and 224c8.
        return dict(chain=chain, secondary_hits=secondary_hits, output_index=candidate,
                    channel=selected, status_code=27 if selected is None else 0,
                    irq_enable_eligible=selected is not None and bool(channels[selected][0] & (1 << 24)),
                    completion_clear_verified=False, release_allowed=False)

    @staticmethod
    def replay_spmi_irq(*, pending, clear_word, polls, masks):
        """One enabled primary channel. Never poll a device or fabricate a timeout."""
        if (type(polls) is not tuple or type(masks) is not tuple
                or any(type(v) is not int or not 0 <= v <= 0xffffffff
                       for v in (pending, clear_word, *polls))
                or any(type(v) is not int or not 0 <= v <= 255 for v in masks)):
            raise ValueError('invalid SPMI IRQ snapshot')
        bits = pending & 255
        for count, value in enumerate(polls, 1):
            if not value & bits:
                return dict(clear_request=(clear_word & ~255) | bits, polls=count, waiting=False,
                            callbacks=[mask & bits for mask in masks if mask & bits],
                            completion_clear_verified=False, release_allowed=False)
        return dict(clear_request=(clear_word & ~255) | bits, polls=len(polls), waiting=True,
                    callbacks=[], completion_clear_verified=False, release_allowed=False)

    @staticmethod
    def _thread_record(handle, total, alternate_count, stored_handle):
        index = (handle & 1023) - 5
        bank = 'alternate' if handle & (1 << 28) else 'main'
        count = alternate_count if bank == 'alternate' else total - alternate_count
        valid = (0 <= index < count and not handle & (1 << 27) and stored_handle == handle)
        return bank, index, valid

    @classmethod
    def replay_cleanup4(cls, handle, *, total, alternate_count, stored_handle):
        """Operation 4 after caller permission checks. A match only reaches 0x3300."""
        if (any(type(x) is not int or not 0 <= x < 2**32
                for x in (handle, total, alternate_count, stored_handle)) or alternate_count > total):
            raise ValueError('invalid cleanup lookup')
        bank, index, valid = cls._thread_record(handle, total, alternate_count, stored_handle)
        return dict(bank=bank, record_offset=index * 384 if valid else None,
                    status=None if valid else 12, cleanup_verified=False, release_allowed=False)

    @classmethod
    def replay_qrd_registration(cls, *, handle, total, alternate_count, stored_handle, record_object,
                                occupied, flags, ssr, primary, alternate, tag, target, cleared=None):
        """Candidate b03 registration with a valid descriptor and stable table snapshots.

        primary and alternate are synthetic object addresses. A successful lookup
        requires a matching full handle in the selected 384-byte record.
        """
        if (any(type(x) is not int or not 0 <= x <= 0xffffffff
                for x in (handle, total, alternate_count, stored_handle, flags))
                or type(record_object) is not int or not 0 < record_object <= 0xffffffff
                or alternate_count > total or type(occupied) is not bool):
            raise ValueError('invalid QRD registration')
        bank, index, valid = cls._thread_record(handle, total, alternate_count, stored_handle)
        status = 4 if not valid else 51 if occupied else 0
        # Registration claims word 0 before publishing +8 and type 1. Model
        # completed records only, with the optional dispatch bitmap check passed.
        dispatch = status == 0 and flags & 5 == 5
        state = cls.replay_qrd_target(ssr=ssr, primary=primary, alternate=alternate,
                                      registration=record_object if dispatch else 0,
                                      tag=tag, target=target, cleared=cleared)
        return dict(state, bank=bank, record_offset=index * 384 if valid else None,
                    registration_status=status, candidate_dispatch=dispatch,
                    candidate_target=target if dispatch and tag == 0xffff0100 else None)

    @staticmethod
    def replay_qrd_target(*, ssr, primary, alternate, registration, tag, target, cleared=None):
        """Synthetic object identities for the b04 trap selector and tagged slot writer."""
        if (any(type(x) is not int or not 0 <= x <= 0xffffffff
                for x in (ssr, primary, alternate, registration, tag, target))
                or (cleared is not None and (type(cleared) is not int or not 0 < cleared <= 0xffffffff))):
            raise ValueError('invalid trap objects')
        selected = alternate if ssr & (1 << 19) else primary
        slot = None
        if primary and selected:
            if selected == registration and tag == 0xffff0100:
                slot = target
            if selected == cleared:  # successful tagged clear after registration
                slot = 0
        return dict(slot=slot, fallback_if_flag_set=3 if slot == 0 else None,
                    binding_verified=False, normal_return_verified=False, release_allowed=False)

    @staticmethod
    def replay_qrd_mode_overlap(events, *, exclusion='none'):
        """Compare hypothetical exclusion scopes on one primary. Writes are atomic here."""
        if exclusion not in ('none', 'transfer', 'through_cache'):
            raise ValueError('invalid mode exclusion')
        if type(events) is not tuple or len(events) != 4:
            raise ValueError('invalid mode trace')
        written = set()
        cached = set()
        for event in events:
            if (type(event) is not tuple or len(event) != 3 or type(event[1]) is not int
                    or event[1] not in (0, 2)):
                raise ValueError('invalid mode event')
            action, mode, status = event
            bit = int(mode == 0)
            if action == 'write' and mode not in written and type(status) is int and 0 <= status <= 65535:
                if exclusion == 'through_cache' and written != cached:
                    raise ValueError('overlap within protected mode call')
                written.add(mode)
                candidate = bit if status == 0 else None
            elif action == 'cache' and mode in written - cached and status is None:
                cached.add(mode)
                cache = bit
            else:
                raise ValueError('invalid mode order or result')
        return dict(candidate_bit=candidate, cache_byte=cache, competition_verified=False,
                    cache_conflict=None if candidate is None else candidate != cache,
                    hardware_state_verified=False, release_allowed=False)

    @classmethod
    def replay_spmi_chunks(cls, chunks):
        """Consecutive read chunks with an explicit precheck and poll history per chunk."""
        if type(chunks) is not tuple or not chunks:
            raise ValueError('invalid SPMI chunks')
        results = []
        for chunk in chunks:
            if (type(chunk) is not tuple or len(chunk) != 3
                    or (results and results[-1]['status_code'])):
                raise ValueError('invalid SPMI continuation')
            before, samples, fallback = chunk
            results.append(cls.replay_adsp_spmi_chunk(before, samples, fallback_bit=fallback))
        return dict(results=results, copied=sum(r['data_copy_path'] for r in results),
                    clear_verified=False, fresh_candidate=False, release_allowed=False)

    @classmethod
    def replay_adsp_spmi_chunk(cls, before, samples, *, fallback_bit=None):
        """One read chunk. The same channel status word gates submission and completion."""
        if type(before) is not int or not 0 <= before <= 0xffffffff or type(samples) is not tuple:
            raise ValueError('invalid SPMI read')
        if not before & 1:
            if samples or fallback_bit is not None:
                raise ValueError('poll without submission')
            result = dict(status_code=1, polls=0, exhausted=False, data_copy_path=False,
                          conversion_generation_verified=False, fresh_candidate=False, release_allowed=False)
        else:
            result = cls.replay_spmi_poll(samples, fallback_bit=fallback_bit)
        return dict(result, submitted=bool(before & 1), zero_observed=0 in samples,
                    unchanged_done=bool(samples and samples[0] == before),
                    stale_status_excluded=False)

    @staticmethod
    def replay_spmi_poll(samples, *, fallback_bit=None):
        """One accepted read command. End at the first nonzero status or 400 polls."""
        if (type(samples) is not tuple or not 1 <= len(samples) <= 400
                or any(type(x) is not int or not 0 <= x <= 0xffffffff for x in samples)
                or any(samples[:-1])):
            raise ValueError('invalid SPMI poll trace')
        status = samples[-1]
        fallback = (status & 9) == 0
        if (not status and len(samples) != 400
                or (fallback and type(fallback_bit) is not bool)
                or (not fallback and fallback_bit is not None)):
            raise ValueError('invalid SPMI poll termination')
        if status & 8:
            code = 7
        elif fallback:
            code = 2 if fallback_bit else 8
        elif status & 2:
            code = 5
        elif status & 4:
            code = 6
        else:
            code = 0
        return dict(status_code=code, polls=len(samples), exhausted=not status,
                    data_copy_path=code == 0, conversion_generation_verified=False,
                    fresh_candidate=False, release_allowed=False)

    @staticmethod
    def replay_adc_register(statuses, *, retry_enabled, prior_timeout):
        """One valid PMIC offset, attached provider, stable retry flag, low-byte status."""
        if (type(statuses) is not tuple or not statuses or type(retry_enabled) is not bool
                or type(prior_timeout) is not bool
                or any(type(x) is not int or not 0 <= x <= 0xffffffff for x in statuses)):
            raise ValueError('invalid ADC register trace')
        limit = 2 if retry_enabled else 1
        attempts = []
        failed = True
        for status in statuses:
            if not failed or (len(attempts) == 4 and attempts[-1] == limit):
                raise ValueError('unexpected PMIC read')
            if not attempts or attempts[-1] == limit:
                attempts.append(0)
            attempts[-1] += 1
            failed = bool(status & 0xff)
        if failed and (len(attempts) < 4 or attempts[-1] < limit):
            raise ValueError('incomplete PMIC read')
        return dict(attempts=attempts, read_ok=not failed, quarantine_required=prior_timeout or failed,
                    late_completion_excluded=False, fresh_candidate=False, release_allowed=False)

    @staticmethod
    def replay_adc_timeout_dumps(failures):
        """Two independent passes. Count failed outer reads before success at each offset."""
        offsets = bytes.fromhex('454610111213151618191a1b4a4f50525354555c5d6c6de5')
        if type(failures) is not tuple or len(failures) != 2:
            raise ValueError('invalid ADC dump count')
        passes = []
        for counts in failures:
            if (type(counts) is not tuple or len(counts) != len(offsets)
                    or any(type(n) is not int or not 0 <= n <= 4 for n in counts)):
                raise ValueError('invalid ADC retry profile')
            attempts = []
            for offset, failed in zip(offsets, counts):
                attempts.extend([offset] * min(4, failed + 1))
                if failed == 4:
                    break
            passes.append(attempts)
        return dict(outer_reads=passes, fresh_candidate=False, idle_verified=False,
                    restoration_verified=False, release_allowed=False)

    @staticmethod
    def replay_adc_result(physical, *, read_ok):
        """Keep a failed method call distinct from a returned, possibly stale result."""
        if type(physical) is not int or not 0 <= physical <= 0xffffffff or type(read_ok) is not bool:
            raise ValueError('invalid physical ADC result')
        mapping = (1, 0, 0, 2, 3, 4)
        logical = mapping[physical] if read_ok and physical < len(mapping) else 0
        return dict(result=logical, output_copied=logical in (1, 4),
                    fresh_candidate=logical == 1, release_allowed=False)

    @staticmethod
    def replay_current_curve(logical, code):
        """Synthetic signed ADC codes within the descriptor full scale only."""
        if (type(logical) is not int or logical not in (46, 55, 56)
                or type(code) is not int or not -28900 <= code <= 28900):
            raise ValueError('invalid ADC curve input')
        # Signed divisions truncate toward zero. The positive-domain table clamps negative inputs.
        scaled = abs(code) * 1875000 // 28900
        if logical != 46:
            scaled = scaled * 41 // 40
        if code < 0:
            scaled = -scaled
        point = (abs(scaled) + 500) // 1000
        point = 0 if scaled < 0 else min(point, 1875)
        return dict(table_input=point, candidate_ma=(point * 5859 + 937) // 1875,
                    calibrated=False, shunt_verified=False, independent_protection_verified=False,
                    release_allowed=False)

    @staticmethod
    def replay_qrd_trap39(*, flag, target, context, index):
        """Candidate b04 vector only. Inputs describe successive conditional checks."""
        if type(flag) is not bool or type(target) is not bool or type(context) is not bool or (
                type(index) is not int or not 0 <= index <= 255):
            raise ValueError('invalid trap snapshot')
        if not flag:
            reason = 2
        elif not target:
            reason = 3
        elif not context:
            reason = 1
        elif index > 8:
            reason = 4
        else:
            reason = None
        return dict(entry=0xfe001fa0, fallback_reason=reason,
                    next_path=0xfe000874 if reason is not None else 0xfe002088,
                    normal_return_verified=False, cleanup_verified=False, release_allowed=False)

    @staticmethod
    def replay_qrd_error(operation, *, registered, callback_returned=None):
        """Type 1 transfer error after acquiring resources, with an optional matched handler."""
        if (operation not in ('read', 'write') or type(registered) is not bool
                or (registered and type(callback_returned) is not bool)
                or (not registered and callback_returned is not None)):
            raise ValueError('invalid QRD error callback')
        # No normal return sequence follows the trap call in the pinned handler.
        # A supplied return is a synthetic counterfactual, never observed evidence.
        continued = not registered or callback_returned
        return dict(callback_argument=int(operation == 'write') if registered else None,
                    trap=39 if registered else None, cleanup_path=continued,
                    normal_return_verified=False, synthetic_return=registered and callback_returned,
                    transfer_status=512 if continued else None,
                    merge_reached=continued and operation == 'read',
                    hardware_state_verified=False, release_allowed=False)

    @staticmethod
    def replay_usb_vote(value, *, external, copy_ok, pending, state, previous, first_child, hook):
        """Index zero, eligible state filter and valid slot 1. No assumption of hardware ICL."""
        if (any(type(x) is not bool for x in (external, copy_ok, hook))
                or any(type(x) is not int or not 0 <= x <= 0xffffffff
                       for x in (value, previous, pending, first_child))
                or type(state) is not int or state not in (6, 7, 8)):
            raise ValueError('invalid USB vote trace')
        # External callback is a no-op. Alternate callback signals even after copy failure.
        unknown = not external and not copy_ok and first_child == 0xffffffff
        changed = not external and first_child == 0xffffffff and value != previous
        return dict(callback_status=0, pending=pending if external else pending | 0x100,
                    coalesced=not external and bool(pending & 0x100),
                    event_handler=None if external else {6: 0x1b3628, 7: 0x1b7464, 8: 0x1bbf8c}[state],
                    candidate=value if not external and copy_ok else None,
                    prior_payload_unknown=not external and not copy_ok,
                    hook_attempted=None if unknown and hook else changed and hook,
                    recompute_attempted=None if unknown else changed,
                    hardware_limit_verified=False, independent_protection_verified=False,
                    shunt_verified=False, release_allowed=False)

    @staticmethod
    def replay_qrd_vote_root(state, minimum, *, model, write_status=None):
        """Changed, enabled node 9 on the QRD constructor path. Offsets only, no bus access."""
        if (type(state) is not int or state not in (6, 7, 8)
                or type(minimum) is not int or not -(1 << 31) <= minimum < (1 << 31)
                or (model is not None and (type(model) is not int or model not in (53, 57, 84, 89)))):
            raise ValueError('invalid vote root')
        callback, boundary = {6: (0x1b3d70, 1000), 7: (0x1b8f10, 800), 8: (0x1bd530, 500)}[state]
        low = minimum < boundary
        base = {53: 0x2600, 57: 0x2600, 89: 0x2300}.get(model)
        # Model 84 bypasses the base stores. Never infer a zero base.
        attempted = low and base is not None
        if ((attempted and (type(write_status) is not int or not 0 <= write_status <= 65535))
                or (not attempted and write_status is not None)):
            raise ValueError('invalid vote write evidence')
        return dict(nodes=(1, 6, 9), callback=callback, low_branch=low,
                    mode=2 if low else None, masked_attempt=(base + 49, 1, 0) if attempted else None,
                    method_status=0 if low and model is None else write_status,
                    cached_byte=0 if attempted else None, hardware_state_verified=False,
                    independent_protection_verified=False, shunt_verified=False, release_allowed=False)

    @staticmethod
    def replay_qrd_high_vote(state, minimum, *, model, adjustment, partner_eligible,
                             partner_cached, primary_cached, reduce_seven=False):
        """Main node 9 setter sequence only, after any auxiliary state 7 request."""
        if (type(state) is not int or state not in (6, 7, 8)
                or type(minimum) is not int or not {6: 1000, 7: 800, 8: 500}[state] <= minimum < 1 << 31
                or type(model) is not int or model not in (53, 57, 89)
                or type(adjustment) is not int or not -(1 << 31) <= adjustment < 1 << 31
                or any(type(flag) is not bool for flag in
                       (partner_eligible, partner_cached, primary_cached, reduce_seven))
                or (reduce_seven and state != 7)):
            raise ValueError('invalid QRD high vote')

        def signed(word):
            return ((word + (1 << 31)) & 0xffffffff) - (1 << 31)

        def divide(word, divisor):
            return (abs(word) // divisor) * (-1 if word < 0 else 1)

        value = divide(signed(minimum * 9), 10) if reduce_seven else minimum
        split = partner_eligible and minimum >= (1200 if state == 8 else 1500)
        if split:
            value = divide(value, 2)
        request = signed(value + adjustment)
        # 0x1ed1ac narrows the signed quotient before the maximum comparison.
        code = min(100, divide(request, 50) & 0xff)
        address = (0x2369 if model == 89 else 0x2669) if state == 6 else 0x2651
        calls = []
        if split:
            calls.append(('partner', request))
            if not partner_cached:
                calls.append(('mode', 1))
        elif partner_eligible and partner_cached:
            calls.append(('mode', 3))
        calls.append(('primary', request))
        if not primary_cached:
            calls.append(('mode', 0))
        return dict(calls=calls, split=split, primary_descriptor=(address, code),
                    hardware_limit_verified=False, independent_protection_verified=False,
                    shunt_verified=False, release_allowed=False)

    @staticmethod
    def replay_qrd_setting(state, model, *, status, raw):
        """Read descriptor-backed settings only. These getters do not sample mode 2."""
        if (type(state) is not int or state not in (6, 7, 8)
                or type(model) is not int or model not in (53, 57, 89)
                or type(status) is not int or not 0 <= status <= 65535
                or (status and raw is not None)
                or (not status and (type(raw) is not int or not 0 <= raw <= 255))):
            raise ValueError('invalid QRD setting result')
        address = (0x2369 if model == 89 else 0x2669) if state == 6 else 0x2651
        if not status and raw > 100:
            status = 514
        return dict(method_offset=36 if state == 6 else 76, address=address, status=status,
                    setting=None if status else raw * 50, mode_two_verified=False,
                    independent_protection_verified=False, shunt_verified=False, release_allowed=False)

    @staticmethod
    def replay_qrd_cached_query(slot, *, selector, cached):
        """Valid arguments. A zero cache can suppress a query or overwrite its output."""
        if (type(slot) is not int or slot not in (152, 160, 164)
                or type(selector) is not int or not 0 <= selector <= 255
                or type(cached) is not int or not 0 <= cached <= 255):
            raise ValueError('invalid QRD cached query')
        # The constructor uses a separate local byte for slot 152 selection.
        skipped = slot == 152 and selector != 89 and cached == 0
        return dict(method={152: 0x1f26b0 if selector == 89 else 0x1f2390,
                            160: 0x1f2c20, 164: 0x1f2cf0}[slot],
                    skipped_with_zero_status=skipped, output_forced_zero=skipped or (slot == 160 and cached == 0),
                    cache_only=slot == 164, fresh_candidate=False, release_allowed=False)

    @staticmethod
    def replay_vote_parent(previous, children, *, enabled, hook):
        """One parent, children in linked-list order, signed 32-bit values."""
        if (type(previous) is not int or not -(1 << 31) <= previous < (1 << 31)
                or type(enabled) is not bool or type(hook) is not bool
                or type(children) is not tuple or not children):
            raise ValueError('invalid vote parent')
        minimum = (1 << 31) - 1
        for entry in children:
            if type(entry) is not tuple or len(entry) != 3:
                raise ValueError('invalid vote child')
            active, value, percent = entry
            if (type(active) is not bool or type(value) is not int or not -(1 << 31) <= value < (1 << 31)
                    or (percent is not None and (type(percent) is not int
                                                 or not -(1 << 31) <= percent < (1 << 31)))):
                raise ValueError('invalid vote value')
            if active:
                if percent is not None:
                    product = ((value * percent + (1 << 31)) & 0xffffffff) - (1 << 31)
                    value = (abs(product) // 100) * (-1 if product < 0 else 1)
                minimum = min(minimum, value)
        changed = minimum != previous
        return dict(minimum=minimum, hook_attempted=changed and hook, propagate=changed and enabled,
                    hardware_limit_verified=False, release_allowed=False)

    @staticmethod
    def replay_qrd_masks(transport, after, samples):
        """Type 1 assumes valid handles and an untouched zero scratch on read failure."""
        if (type(transport) is not int or transport not in (0, 1, 2) or type(after) is not bool
                or type(samples) is not tuple or len(samples) != 4):
            raise ValueError('invalid QRD configuration')
        attempts, status, read_errors = [], 0, 0
        masks = ((0x2c5d, 1), (0x2ccf, 2), (0x2ca9, 1), (0x2c60, 8))
        for index, ((offset, mask), sample) in enumerate(zip(masks, samples)):
            if type(sample) is not tuple or len(sample) != 3:
                raise ValueError('invalid QRD sample')
            byte, read, write = sample
            if (type(read) is not int or not 0 <= read <= 65535
                    or (read and byte is not None)
                    or (not read and (type(byte) is not int or not 0 <= byte <= 255))):
                raise ValueError('invalid QRD read')
            target = mask if index < 2 or after else 0
            read_errors |= read
            if read and transport != 1:
                if write is not None:
                    raise ValueError('unexpected QRD write')
                merged = None
                status |= read
            else:
                if type(write) is not int or not 0 <= write <= 65535:
                    raise ValueError('invalid QRD write')
                # 0xac920 ignores the read status and replaces it with the write result.
                merged = ((0 if read else byte) & ~mask) | target
                status |= write
            attempts.append((offset, merged))
        return dict(attempts=attempts, status_bits=status, read_error_bits=read_errors,
                    restoration_verified=False, hardware_state_verified=False, release_allowed=False)

    @staticmethod
    def replay_qrd_total(base, branches):
        """Layout byte 1, matched QRD objects with byte 338 set. No register access."""
        if (base is not None and (type(base) is not int or not -(1 << 31) <= base < (1 << 31))
                or type(branches) is not tuple or len(branches) > 2):
            raise ValueError('invalid QRD current snapshot')
        total, scratch, status = base, 0, 0
        reused = False
        contributions = []
        for branch in branches:
            if type(branch) is not tuple or len(branch) != 4:
                raise ValueError('invalid QRD current branch')
            before, read, after, word = branch
            if (any(type(x) is not int or not 0 <= x <= 65535 for x in (before, read, after))
                    or (word is not None and (type(word) is not int or not -(1 << 31) <= word < (1 << 31)))):
                raise ValueError('invalid QRD current evidence')
            # The second call receives the first call's scaled output buffer.
            status |= before | read | after
            if word is None:
                reused = True
            else:
                scratch = word
            scratch = ((scratch * 1000 + (1 << 31)) & 0xffffffff) - (1 << 31)
            contribution = (abs(scratch) // 1000) * (-1 if scratch < 0 else 1)
            contributions.append(contribution)
            if total is not None:
                total = ((total + contribution + (1 << 31)) & 0xffffffff) - (1 << 31)
        return dict(log_word=total, contributions=contributions, status_bits=status,
                    scratch_reused=reused, configuration_calls=2 * len(branches),
                    read_only_verified=False, restoration_verified=False,
                    independent_protection_verified=False, shunt_verified=False, release_allowed=False)

    @staticmethod
    def replay_smb_branch(low, high):
        """Conversion only, assuming a completed subtype 75 index-zero pair."""
        if any(type(x) is not int or not 0 <= x <= 255 for x in (low, high)):
            raise ValueError('invalid SMB current bytes')
        raw = int.from_bytes(bytes((low, high)), 'little', signed=True)
        return dict(raw=raw, candidate_ma=int(raw * 0.48875), coherent_pair_verified=False,
                    shunt_verified=False, release_allowed=False)

    @classmethod
    def replay_pm07_total(cls, base, branches, *, available, result, base_status=0):
        """Direct-add path only. Each enabled branch supplies (status, output word or no write)."""
        adc = cls.replay_pm07_adc(46, available=available, result=result, transport_status=base_status)
        if (type(base) is not int or not -(1 << 31) <= base < (1 << 31)
                or type(branches) is not tuple or len(branches) > 2):
            raise ValueError('invalid current accumulator')
        total = base if adc['output_copied'] else None
        scratch = 0
        failed = False
        for branch in branches:
            if type(branch) is not tuple or len(branch) != 2:
                raise ValueError('invalid current branch')
            status, word = branch
            if (type(status) is not int or not 0 <= status <= 65535
                    or (word is not None and (type(word) is not int or not -(1 << 31) <= word < (1 << 31)))):
                raise ValueError('invalid current result')
            failed |= status != 0 or word is None
            if word is not None:
                scratch = word
            if total is not None:
                total = ((total + scratch + (1 << 31)) & 0xffffffff) - (1 << 31)
        return dict(log_word=total, branch_unreliable=failed,
                    base_only_candidate=adc['candidate_sample'] and not branches,
                    independent_protection_verified=False, shunt_verified=False, release_allowed=False)

    @staticmethod
    def replay_vin_mux(model, previous, *, read_status=0, write_status=0):
        """Synthetic PM07 selector three. Never issue the firmware's bus operations."""
        if (type(model) is not int or model not in (32, 41, 46, 50, 71, 76, 89)
                or type(previous) is not int or not 0 <= previous <= 255
                or any(type(v) is not int or not 0 <= v <= 65535 for v in (read_status, write_status))):
            raise ValueError('invalid VIN mux evidence')
        callback = model in (71, 76, 89)
        attempted = callback and not read_status
        return dict(callback=callback, register=0x2cbc if callback else None,
                    proposed_byte=(previous & 0xfc) | 3 if attempted else None,
                    mux_status=(read_status or write_status) if callback else 513,
                    adc_attempted=True, read_only_verified=False, release_allowed=False)

    @staticmethod
    def replay_pm07_adc(logical, *, available, result, transport_status=0, mux_status=0):
        """Model the reviewed VIN selector and type-five PM07 lookup independently."""
        if (type(logical) is not int or logical not in (11, 46) or type(available) is not bool
                or type(result) is not int or not 0 <= result <= 4
                or any(type(x) is not int or not 0 <= x <= 65535 for x in (transport_status, mux_status))
                or (logical == 46 and mux_status)):
            raise ValueError('invalid PM07 ADC trace')
        # Exhausting 41..46 leaves index 47, which passes the firmware's <=60 check.
        # Never infer which channel an unchanged caller byte would select.
        selected = logical if logical == 11 or available else None
        copied = available and transport_status == 0 and result in (1, 4)
        return dict(selected=selected, lookup_status=0 if logical == 46 else None,
                    channel={11: 0x12, 46: 0x17}.get(selected), output_copied=copied,
                    candidate_sample=copied and result == 1 and mux_status == 0,
                    independent_protection_verified=False, shunt_verified=False, release_allowed=False)

    @staticmethod
    def replay_smb_query(status_byte):
        """Inspect the auxiliary selector-zero branch without invoking its operations."""
        if type(status_byte) is not int or not 0 <= status_byte <= 255:
            raise ValueError('invalid SMB status')
        return dict(ocp_bit=bool(status_byte & 4), auxiliary_writes_possible=bool(status_byte & 2),
                    read_only_verified=False, latch_clear_verified=False, release_allowed=False)

    @classmethod
    def replay_qc_update(cls, partner, command, count, *, command_status=0, threshold_status=0):
        """Synthetic 5 V starting point with uninterrupted QC steps. No hardware I/O."""
        if (type(partner) is not int or not 0 <= partner <= 255 or type(command) is not int
                or command not in (16, 32) or type(count) is not int
                or any(type(s) is not int or not 0 <= s <= 65535 for s in (command_status, threshold_status))):
            raise ValueError('invalid QC request')
        step, limit = (200, 35) if partner == 12 else (20, 350)
        if not 0 <= count <= limit:
            raise ValueError('invalid QC counter')
        updated = count + (1 if command == 32 else -1)
        result = dict(count=count, status=512, operations=[], requested_mv=None, encoded=None,
                      candidate_mv=None, hardware_feedback_verified=False, release_allowed=False)
        if not 0 <= updated <= limit:
            if command_status or threshold_status:
                raise ValueError('status without a QC operation')
            return result
        requested = 5000 + updated*step - 600
        code = cls.encode_aicl(requested)
        # Status is accumulated after both operations. A failure invalidates the
        # expected pair even though the counter has already changed.
        status = command_status | threshold_status
        operations = ['command', 'threshold'] if command == 32 else ['threshold', 'command']
        result.update(count=updated, status=status, operations=operations, requested_mv=requested,
                      encoded=code, candidate_mv=None if status else cls.replay_aicl_threshold(code, 0)['threshold_mv'])
        return result

    @staticmethod
    def encode_aicl(mv):
        if type(mv) is not int or not -(1 << 31) <= mv < (1 << 31):
            raise ValueError('invalid AICL voltage')
        mv = max(4100, min(19200, mv))
        if mv < 4800:
            return (mv - 4100)//100
        if mv < 12800:
            return 7 + (mv - 4800)//200
        return 47 + (mv - 12800)//400

    @classmethod
    def replay_platform_rebind(cls, selector, *, gate, prior_ready, teardown_called):
        """Assume an existing gauge allocation and a second platform selection."""
        if (type(selector) is not int or not 0 <= selector <= 0xffffffff
                or any(type(x) is not bool for x in (gate, prior_ready, teardown_called))):
            raise ValueError('invalid platform rebind')
        events = ['init' if prior_ready else 'init_error']
        if teardown_called:
            events.append('platform_deinit')
        if selector == 4 and gate:
            events.append('init')
        state = cls.replay_gauge_sampling(events)
        return dict(state, external_selected=selector == 4,
                    reconstructed=state['outcomes'][1:] == ['released', 'initialized'],
                    teardown_invocation_verified=False)

    @staticmethod
    def replay_gauge_cleanup(pointer, *, ready, transport_status):
        """Synthetic call to the external teardown with a previously published pointer."""
        if (type(pointer) is not int or not 0 < pointer <= 0xffffffff or type(ready) is not bool
                or (ready and (type(transport_status) is not int or not 0 <= transport_status <= 65535))
                or (not ready and transport_status is not None)):
            raise ValueError('invalid gauge cleanup')
        complete = ready and transport_status == 0
        return dict(free_requested=ready and 0x60332ed8 < pointer < 0x603d3ed8,
                    pointer_cleared=ready, secondary_cleanup_attempted=ready,
                    reset_calls=2 if complete else 0, ready_after=ready and not complete,
                    status=transport_status if ready else 0, allocator_success_verified=False,
                    teardown_invocation_verified=False, sample_verified=False, release_allowed=False)

    @staticmethod
    def replay_gauge_sampling(events):
        """Fresh boot, successful allocation, and the observed post-allocation error exit."""
        allocated = ready = False
        outcomes = []
        for event in events:
            if event == 'init':
                if allocated:
                    outcomes.append('already_allocated')
                else:
                    allocated = ready = True
                    outcomes.append('initialized')
            elif event == 'init_error' and not allocated:
                allocated = True
                outcomes.append('error_returned_zero')
            elif event in ('deinit', 'platform_deinit'):
                # The external-gauge platform calls the same wrapper but discards its status.
                if ready:
                    allocated = ready = False
                    outcomes.append('released')
                else:
                    outcomes.append('cleanup_skipped')
            elif event == 'sample':
                outcomes.append('attempt_read' if allocated and ready else 'zero_without_read')
            else:
                raise ValueError('invalid gauge lifecycle')
        return dict(allocated=allocated, ready=ready, outcomes=outcomes,
                    retry_blocked=allocated and not ready,
                    sample_verified=False, release_allowed=False)

    @classmethod
    def replay_glink_reconnect(cls, native_pending, client_pending, *, native_remove):
        """Quiescent snapshot of two distinct queues. Native removal is optional."""
        if (type(native_remove) is not bool or any(type(x) is not int or not 0 <= x <= 65535
                                                   for x in (native_pending, client_pending))):
            raise ValueError('invalid reconnect snapshot')
        steps = []
        if native_remove:
            steps = ['disable_irq', 'cancel_work_sync', 'free_deferred', 'remove_children',
                     'destroy_idrs', 'flush_worker', 'stop_thread']
        client = cls.replay_glink_queue(['enqueue']*client_pending +
                                        ['disconnect', 'unregister', 'connect', 'register'] +
                                        ['consume']*client_pending)
        return dict(native_steps=steps, native_remaining=0 if native_remove else native_pending,
                    client_quarantined=client['outcomes'].count('quarantined'),
                    producer_quiescence_verified=False, reuse_drain_verified=False, release_allowed=False)

    @staticmethod
    def replay_gauge_status(caller, prior, init_status, *, gate):
        """Trace one gauge return through either caller on the reviewed paths."""
        if (caller not in ('property38', 'stub') or type(gate) is not bool
                or type(prior) is not int or not 0 <= prior <= 65535
                or (gate and (type(init_status) is not int or not 0 <= init_status <= 65535))
                or (not gate and init_status is not None)):
            raise ValueError('invalid gauge status')
        stub = (init_status if gate else 0) if caller == 'stub' else None
        return dict(stub_status=stub, preserved_init_error=bool(stub),
                    outer_status=prior, outer_checked_init=False,
                    gauge_verified=False, release_allowed=False)

    @staticmethod
    def replay_endpoint_close(events, *, rpmsg_present=True):
        """Two initially mapped IDs. CLOSE and CLOSE_ACK may arrive independently."""
        if type(rpmsg_present) is not bool:
            raise ValueError('invalid RPMsg binding')
        local = remote = True
        actions = []
        attempted = warned = mailbox_error = False
        for event in events:
            if event in ('close', 'close_tx_error', 'close_mailbox_error'):
                if not remote:
                    # The warning path contains BRK. Later events in this
                    # replay assume a returning handler.
                    warned = True
                    actions.append('remote_miss')
                    continue
                actions.append('cancel_work_sync')
                if rpmsg_present:
                    actions.append('unregister_rpmsg')
                attempted = True
                mailbox_error = event == 'close_mailbox_error'
                actions += ['ack_failed' if event == 'close_tx_error' else 'send_ack',
                            'remove_remote', 'put_remote']
                remote = False
            elif event == 'close_ack':
                actions.append('wake')
                if not local:
                    actions.append('local_miss')
                    continue
                actions += ['remove_local', 'clear_280', 'clear_393', 'put_local']
                local = False
            else:
                raise ValueError('invalid close event')
        return dict(actions=actions, local_mapped=local, remote_mapped=remote,
                    ack_attempts=int(attempted), duplicate_warning=warned,
                    mailbox_error_unchecked=mailbox_error,
                    peer_receipt_verified=False,
                    callbacks_drained=False, release_allowed=False)

    @classmethod
    def replay_endpoint_reset(cls, *, matched, notifications, queued):
        """After the observed close branch or fresh allocation. Tag arrivals for tests only."""
        if type(matched) is not bool or type(notifications) is not list:
            raise ValueError('invalid endpoint reset')
        cleared = [280] if matched else [280, 312]
        origins = {}
        for notice in notifications:
            if (type(notice) is not tuple or len(notice) != 2 or type(notice[0]) is not int
                    or notice[0] not in (280, 312) or notice[1] not in ('old', 'new')):
                raise ValueError('invalid completion notification')
            origins.setdefault(*notice)
        completions = []
        for offset in cleared:
            completions.append(offset in origins)
            if offset not in origins:
                break
        result = cls.replay_endpoint_rebuild(matched=matched, completions=completions, queued=queued)
        return dict(result, cleared=cleared, stale_waits=[x for x in result['waits'] if origins.get(x) == 'old'])

    @classmethod
    def replay_endpoint_rebuild(cls, *, matched, completions, queued):
        """Successful send-open, one old client, synthetic epochs on reconnect."""
        waits = [280] if matched else [280, 312]
        if (type(matched) is not bool or type(queued) is not bool or type(completions) is not list
                or any(type(x) is not bool for x in completions)
                or len(completions) > len(waits) or not completions or not all(completions[:-1])
                or (completions[-1] and len(completions) != len(waits))):
            raise ValueError('invalid endpoint completion order')
        restored = completions[-1]
        events = (['enqueue'] if queued else []) + ['disconnect', 'unregister']
        if restored:
            events += ['connect', 'register']
        if queued:
            events.append('consume')
        return dict(waits=waits[:len(completions)], timeout_ticks=1250, callback_installed=restored,
                    queue=cls.replay_glink_queue(events), live_generation_verified=False,
                    release_allowed=False)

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

    def replay_pmic_scan(self, records):
        """Synthetic sequential detection, advancing by the reported slave count."""
        if type(records) is not dict or any(type(i) is not int or not 0 <= i <= 13 for i in records):
            raise ValueError('invalid scan records')
        devices = {}
        index = 0
        while index <= 13:
            raw = records.get(index)
            if raw is None:
                index += 1
                continue
            device = self.replay_sdam_device(index, raw)
            if device['model'] not in (32, 41, 46, 47, 50, 71, 74, 76, 89):
                raise ValueError('unreviewed scan model')
            if index + device['slave_count'] > 255:
                raise ValueError('wrapped scan index')
            devices[index] = device
            index += device['slave_count']
        if set(records) - devices.keys():
            raise ValueError('unreachable scan record')
        return dict(nodes=self.pmic_nodes.copy(), devices=devices,
                    scale_argument=devices.get(0, {}).get('scale_argument'),
                    icl_argument=devices.get(7, {}).get('icl_argument'),
                    live_binding_verified=False, shunt_verified=False, release_allowed=False)

    @staticmethod
    def replay_collapse_cache(platform, events):
        """Replay delivered IRQ rows and the ICL setters. No register transactions."""
        if platform not in ('qbg', 'external'):
            raise ValueError('invalid fault table')
        cached = None
        writes = []
        for event in events:
            if type(event) is not tuple or len(event) != 3:
                raise ValueError('invalid collapse event')
            kind, value, ok = event
            if type(value) is not int or type(ok) is not bool:
                raise ValueError('invalid collapse input')
            if kind == 'irq' and value in ((2, 4, 8) if platform == 'qbg' else (2,)):
                cached = True
            elif kind in ('usb', 'pd') and -1 <= value < 2**31:
                if value in (-1, 0):
                    continue
                cached = False
                writes.append((min(value, 2000) if kind == 'pd' else value, ok))
            else:
                raise ValueError('unreviewed collapse event')
        return dict(cached=cached, icl_attempts=writes, voltage_recovered=None,
                    input_cutoff_verified=False, release_allowed=False)

    def replay_gauge_detection(self, project, preliminary, attempts):
        """Second preliminary status gates the ID loop. None models an unchanged word."""
        if (type(project) is not int or project not in self.projects or type(preliminary) is not int
                or not 0 <= preliminary <= 65535 or type(attempts) is not list
                or (len(attempts) != 0 if preliminary else not 1 <= len(attempts) <= 5)):
            raise ValueError('invalid gauge detection')
        word = 0
        candidate = None
        for index, sample in enumerate(attempts):
            if sample is not None:
                if type(sample) is not int or not 0 <= sample <= 65535:
                    raise ValueError('invalid gauge word')
                word = sample
            candidate = self.replay_gauge_register(project, word)['candidate_register']
            if (word == 0 or candidate is not None or index == 4) != (index == len(attempts)-1):
                raise ValueError('invalid gauge retry sequence')
        return dict(saved_status=preliminary, retries=max(0, len(attempts)-1),
                    table_register=None if preliminary else candidate or 0x14,
                    candidate_register=candidate, active_gauge_verified=False, release_allowed=False)

    def replay_gauge_register(self, project, device_id):
        """Candidate address after the type table and both post-table overrides."""
        if (type(project) is not int or project not in self.projects
                or type(device_id) is not int or not 0 <= device_id <= 0xffff):
            raise ValueError('invalid waffle gauge selection')
        register = {0x0421: 0x10, 0x0602: 0x14, 0xa5ff: 0x0c, 0xffa5: 0x0c}.get(device_id)
        return dict(candidate_register=register, active_gauge_verified=False, release_allowed=False)

    @staticmethod
    def replay_sdam_device(index, identification):
        """Seven synthetic bytes from the PMIC scan, including model and slave count."""
        if (type(index) is not int or not 0 <= index <= 13 or type(identification) is not bytes
                or len(identification) != 7):
            raise ValueError('invalid PMIC identification')
        model = 89 if identification[5] in (90, 91) else identification[5]
        # Rows 2 and 17 overlap only for model 76. USB rejects 60 and 68
        # after the outer model match. These are candidate operations only.
        sdam = index <= 10 and model in (47, 74, 76)
        icl = WaffleHal._icl_address(model) if index <= 10 else None
        return dict(model=model, slave_count=identification[6] or 2,
                    base_slave=index if sdam else None, icl_argument=icl,
                    scale_argument=0x86bf if sdam and model in (74, 76) else None,
                    physical_shunt_verified=False, input_verified=False, release_allowed=False)

    @staticmethod
    def replay_icl_config(address, raw, *, read_ok, collapse_cached):
        """A configured limit and cached collapse bit cannot confirm a trip."""
        masks = {0x1370: 127, 0x2952: 255}
        if (type(address) is not int or address not in masks or type(raw) is not int or not 0 <= raw <= 255
                or type(read_ok) is not bool or type(collapse_cached) is not bool):
            raise ValueError('invalid USB limit read')
        return dict(config_value=(raw & masks[address])*50 if read_ok else None,
                    collapse_cached=collapse_cached, effective_limit_ma=None,
                    hardware_feedback_verified=False, independent_protection_verified=False,
                    release_allowed=False)

    @staticmethod
    def replay_gauge_selection(project):
        """A missing record and a real type zero can share the firmware return value."""
        if project is not None and (type(project) is not bytes or len(project) != 100):
            raise ValueError('invalid project record')
        code = project[75] if project is not None else None
        return dict(project_type=code, getter_result=code or 0,
                    type_two_branch=None if code is None else code == 2,
                    active_gauge_verified=False, release_allowed=False)

    @classmethod
    def replay_remote_bcc(cls, *, gate, sample, read_status, flags):
        """Synthetic external-gauge branch. Only current and classifier are populated.
        On failed reads sample represents the saved register, not a new observation.
        """
        if (type(gate) is not bool or type(sample) is not int or not -32768 <= sample <= 32767
                or type(read_status) is not int or not 0 <= read_status <= 65535
                or (not gate and read_status) or type(flags) is not tuple or len(flags) != 2
                or any(type(x) is not bool for x in flags)):
            raise ValueError('invalid remote BCC state')
        flag185, flag186 = flags
        classifier = 1 if flag186 else 0 if flag185 else -1
        # The AP requests 512 bytes. The remote can fill a word even
        # when its status causes the envelope to declare zero bytes.
        wire = -1000*sample if gate else 0
        frame = bytearray(528)
        struct.pack_into('<III', frame, 0, 0x800a, 1, 0x10003)
        struct.pack_into('<i', frame, 12+32, wire)
        struct.pack_into('<i', frame, 12+68, classifier)
        length = 0 if read_status else 512
        struct.pack_into('<I', frame, 524, length)
        candidate = cls.replay_bcc_frame(bytes(frame))['candidate_value'] if length and gate else None
        return dict(frame=bytes(frame), candidate_value=candidate, units_verified=False,
                    active_gauge_verified=False, freshness_verified=False, release_allowed=False)

    @staticmethod
    def replay_remote_power(model, raw, control, *, read_ok, setter_ok):
        """Independent synthetic IBAT scale and OTG control. No input budget."""
        if (any(type(x) is not int or not 0 <= x <= 255 for x in (model, raw, control))
                or type(read_ok) is not bool or type(setter_ok) is not bool):
            raise ValueError('invalid remote scale or OTG control')
        scale = {1: 20, 2: 25}.get(raw, 10) if read_ok and model in (74, 76) else None
        return dict(ibat_scale_tenths=scale,
                    otg_request_ma=(control & 127)*50, setter_ok=setter_ok,
                    input_limit_ma=None, physical_shunt_verified=False,
                    hardware_feedback_verified=False, release_allowed=False)

    @staticmethod
    def replay_smart_bcc(samples, mode):
        """AP buffer word 8. Inputs are already scaled, with synthetic provenance.
        Each tuple supplies the 490 status/value and optional 404 transport status/value.
        """
        if type(mode) is not int or mode not in (0, 1) or type(samples) is not list or len(samples) not in (1, 2):
            raise ValueError('invalid smart BCC configuration')
        def signed(value):
            return type(value) is int and -(1 << 31) <= value < 1 << 31
        paths = []
        values = []
        for sample in samples:
            if type(sample) is not tuple or len(sample) != 4:
                raise ValueError('invalid gauge tuple')
            status, cached, transfer, fallback = sample
            if not signed(status) or status > 0:
                raise ValueError('invalid gauge status')
            if status == 0 and signed(cached) and transfer is None and fallback is None:
                paths.append(490)
                values.append(cached)
            elif status < 0 and cached is None and signed(transfer) and transfer <= 0 and signed(fallback):
                paths.append(404)
                # On failure the vendor can return a saved value with status 0.
                if transfer == 0:
                    values.append(fallback)
            else:
                raise ValueError('inconsistent current source')
        total = sum(values)
        candidate = None
        if len(values) == len(samples) and signed(total):
            candidate = (total + int(total < 0)) >> 1 if mode == 1 else total
        return dict(paths=paths, candidate_value=candidate, freshness_verified=False,
                    input_verified=False, units_verified=False, release_allowed=False)

    @classmethod
    def replay_bcc_query(cls, status, frame=None, *, same_epoch=False):
        """A frame may be cached, late or delivered to a different request.
        Epochs are test annotations, never inferred from the wire.
        """
        if type(status) is not int or not -4095 <= status <= 0 or type(same_epoch) is not bool:
            raise ValueError('invalid BCC completion')
        sample = cls.replay_bcc_frame(frame) if frame is not None else None
        accepted = status == 0 and same_epoch and sample is not None
        return dict(status=status, candidate_value=sample['candidate_value'] if accepted else None,
                    freshness_verified=False, units_verified=False, input_verified=False,
                    protection_verified=False, release_allowed=False)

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
