"""Local PJD110 adapter for the offline diagnostic contract. No Binder or device access."""
import json
import re
from pathlib import Path
import sys

if __package__:
    from .registration import replay_event31
    from .link import Link
    from .usb_service import UsbEvidence, UsbService
else:
    from registration import replay_event31
    from link import Link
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
                or parent['live_binding_verified'] is not False):
            raise ValueError('unreviewed PMK8550 parent')
        pps = observe['protection']['pps']
        if (topology['protection']['pps_input_node_present'] is not False
                or pps['rmos_offsets'] != [2936, 3644] or pps['functions'] != [310, 307, 1007]
                or pps['input_callback'] != 0x9f090 or pps['direct_consumer_verified'] is not False
                or pps['shunt_calibration_verified'] is not False):
            raise ValueError('unreviewed PPS impedance')
        provider = observe['protection']['sdam']
        if (provider['binding'] != 'qcom,spmi-sdam' or provider['read_offset'] != 0x19c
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
        monitor = evidence['vendor_dlkm']['pmic_monitor']
        if (monitor['name'] != 'oplus_bsp_dfr_pmic_monitor' or
                monitor['conditional_regmap_update'] is not True or
                (monitor['register_offset'], monitor['mask'], monitor['value']) != (0xe5, 255, 1) or
                (monitor['low_mask'], monitor['high_shift']) != (7, 4) or
                monitor['coherent_snapshot_verified'] is not False or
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
        fatal = loader['fatal']
        if (loader['pid1_handler'] != 0x1237c0 or loader['conditional_sysrq'] is not True
                or loader['restart_request'] is not True
                or loader['stage_calls'] != {'selinux_setup': [0x125a6c, 0x125a74],
                                              'second_stage': [0xe60cc, 0xe60d4]}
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
