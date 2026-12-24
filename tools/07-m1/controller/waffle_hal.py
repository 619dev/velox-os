"""Local PJD110 adapter for the offline diagnostic contract. No Binder or device access."""
import json
import re
from pathlib import Path
import sys

if __package__:
    from .link import Link
    from .usb_service import UsbEvidence, UsbService
else:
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
        tasklet = effects['thermal']['mask']['tasklet']
        teardown = message['teardown']
        scope = effects['ramdisks']
        wired = observe['wired']
        if ((wired['usb_property'], wired['property_name'], wired['limit_property']) != (17, 'CURRENT_NOW', 38)
                or wired['scales_negative_return'] is not True or wired['power_supply_multiplier'] != 1000
                or wired['input_current_now_binding_verified'] is not False):
            raise ValueError('unreviewed current property')
        if (event['release_tasklet_offset'] != 0x3d0 or event['terminate_kills_tasklet'] is not False or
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
        if (cancel['timeout_target'] != 0x850 or message['queued_work_offset'] != 0x11008 or
                message['attribute']['declared_mode'] != '0644'):
            raise ValueError('unreviewed reporting path')
        if topology['olc']['property_present'] is not False or tracking['no_property_slot6'] != 0:
            raise ValueError('unreviewed exception configuration')
        # Keep vendor-specific reasons behind the adapter. The common service
        # sees the same interface even if another device uses no GPI or MMS.
        self._checks = {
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
                                  and self._checks['event_generation'] is True),
            irq_replay_excluded=(effects['thermal']['mask']['replay']['replay_excluded'] is True
                                 and self._checks['resend_tasklet_idle'] is True),
            reporting_work_drained=all(self._checks[k] is True for k in (
                'subscribers_idle', 'tracking_thread_stopped', 'abnormal_work_drained')),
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
        service = evidence['service']
        policy = service['merged_policy']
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
        return dict(mapping_files_matched=True, owner_change_requested=True, current_readers=sorted(k for k in expected if 'Olc' not in k), effective_access_verified=False,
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

    @staticmethod
    def replay_shutdown(generation, events):
        """Synthetic sequencing contract. No observation here updates the hardware snapshot."""
        if type(generation) is not int or generation < 0:
            raise ValueError('invalid generation')
        seen = set()
        prerequisites = {
            'block_publication': set(),
            'sync_irq': {'block_publication'},
            'drain_tasklet': {'sync_irq'},
            'unsubscribe': set(),
            'join_dispatch': {'unsubscribe'},
            'stop_requested': set(),
            'thread_exited': {'stop_requested', 'join_dispatch'},
            'cancel_work_sync': {'thread_exited'},
        }
        for epoch, action in events:
            if (type(epoch) is not int or epoch != generation or action not in prerequisites
                    or action in seen or not prerequisites[action] <= seen):
                return False
            seen.add(action)
        return seen == prerequisites.keys()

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
