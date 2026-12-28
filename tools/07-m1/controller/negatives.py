"""Negative cases on real copies, always inside the offline test container."""
import json
from pathlib import Path
import unittest

import struct
from tree import Tree, checked, lib
from usb2 import board, capped, UCSI, SWITCH
from profile import check_gauge_group, check_wireless_rx, duplicate_monitors, olc_defaults, switch_bus
from profile import LOCAL_ADC, auxiliary_feedback, named_feedback, protection_paths, aicl_policy, wired_paths, simulate, topology, current_channels


class Profiles(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.spec = json.loads(Path('/board/usb-lab.json').read_text())
        cls.tree = Tree('/input/base2.dtb')
        cls.tree.apply(Tree('/input/board3.dtbo'))
        cls.buf = bytes(cls.tree.buf)

    def setUp(self):
        self.tree.buf.raw = self.buf

    def test_wrong_gauge_function_variant(self):
        check_gauge_group(self.tree, 'board3.dtbo')
        self.assertRaisesRegex(ValueError, 'child function group', check_gauge_group, self.tree, 'board7.dtbo')

    def test_extra_wireless_match(self):
        node = self.tree.node('/soc/oplus,mms_gauge')
        name = b'oplus,chg_wls\0'
        checked(lib.fdt_setprop(self.tree.buf, node, b'compatible', name, len(name)))
        self.assertRaisesRegex(ValueError, 'instance count', check_wireless_rx, self.tree)

    def test_duplicate_debug_slave(self):
        root = '/soc/qcom,pmic_glink_log/qcom,pmic_glink_debug'
        node = self.tree.node(root + '/i2c@107/qcom,smb1502@69')
        checked(lib.fdt_setprop(self.tree.buf, node, b'reg', struct.pack('>I', 0x68), 4))
        self.assertRaisesRegex(ValueError, 'debug bus or endpoint', current_channels, self.tree)

    def test_debug_pmic_sid_conflict(self):
        node = self.tree.node('/soc/qcom,spmi-debug@10b14000/qcom,pm8550b-debug@7')
        checked(lib.fdt_setprop(self.tree.buf, node, b'reg', struct.pack('>II', 0, 0), 8))
        self.assertRaisesRegex(ValueError, 'PMIC SID mirror mismatch', simulate, self.tree, self.spec)

    def test_pmk_sleep_config_change(self):
        parent = self.tree.node('/soc/qcom,spmi@c42d000/qcom,pmk8550@0')
        checked(lib.fdt_setprop(self.tree.buf, parent, b'qcom,can-sleep', b'', 0))
        self.assertRaisesRegex(ValueError, 'PMK8550 regmap selection', simulate, self.tree, self.spec)

    def test_pps_input_alias(self):
        node = self.tree.node('/soc/oplus,ufcs_charge/oplus,impedance_node/ufcs_input_impedance')
        checked(lib.fdt_setprop(self.tree.buf, node, b'node_name', b'pps_input\0', 10))
        self.assertRaisesRegex(ValueError, 'PPS input impedance node|UFCS input impedance policy',
                               simulate, self.tree, self.spec)

    def test_ocp_provider_base_change(self):
        node = self.tree.node('/soc/qcom,spmi@c42d000/qcom,pmk8550@0/sdam@7000')
        checked(lib.fdt_setprop(self.tree.buf, node, b'reg', struct.pack('>I', 0x7100), 4))
        self.assertRaisesRegex(ValueError, 'OCP SDAM provider', simulate, self.tree, self.spec)

    def test_extra_ocp_reference_without_log_name(self):
        log = self.tree.cells(self.tree.node('/soc/oplus-ocp-state-log'), 'nvmem-cells')[0]
        checked(lib.fdt_setprop(self.tree.buf, self.tree.node('/soc'), b'nvmem-cells', struct.pack('>I', log), 4))
        self.assertRaisesRegex(ValueError, 'unexpected OCP cell reference', simulate, self.tree, self.spec)

    def test_dynamic_ecm_bank(self):
        name = b'amoled-ecm-sdam0\0'
        checked(lib.fdt_setprop(self.tree.buf, self.tree.node('/soc'), b'nvmem-names', name, len(name)))
        self.assertRaisesRegex(ValueError, 'additional NVMEM writer binding', simulate, self.tree, self.spec)

    def test_reboot_cell_redirect(self):
        node = self.tree.node('/soc/reboot_reason')
        gpu = self.tree.node('/soc/qcom,gpu-dump-skip-cdev')
        checked(lib.fdt_setprop(self.tree.buf, node, b'nvmem-cells', self.tree.prop(gpu, 'nvmem-cells'), 4))
        self.assertRaisesRegex(ValueError, 'NVMEM writer target', simulate, self.tree, self.spec)

    def test_ocp_log_alias_change(self):
        node = self.tree.node('/soc/oplus-ocp-state-log')
        notifier = self.tree.node('/soc/regulator-ocp-notifier')
        alarm = self.tree.cells(notifier, 'nvmem-cells')[1]
        checked(lib.fdt_setprop(self.tree.buf, node, b'nvmem-cells', struct.pack('>I', alarm), 4))
        self.assertRaisesRegex(ValueError, 'shared OCP log', simulate, self.tree, self.spec)

    def test_new_input_sensor_property(self):
        node = self.tree.node(LOCAL_ADC)
        checked(lib.fdt_setprop(self.tree.buf, node, b'qcom,usbin-imon', struct.pack('>I', 1), 4))
        self.assertRaisesRegex(ValueError, 'input measurement property', simulate, self.tree, self.spec)

    def test_new_shunt_property(self):
        node = self.tree.node(LOCAL_ADC)
        checked(lib.fdt_setprop(self.tree.buf, node, b'board,sample-r-microohms', struct.pack('>I', 5), 4))
        self.assertRaisesRegex(ValueError, 'input measurement property', simulate, self.tree, self.spec)

    def test_rx_106_missing_from_group(self):
        path, = self.tree.resolve('/soc/oplus,virtual_rx', 'oplus,rx_ic_func_group', 1)
        node = self.tree.node(path)
        functions = self.tree.cells(node, 'functions')
        functions.remove(106)
        data = struct.pack('>' + 'I'*len(functions), *functions)
        checked(lib.fdt_setprop(self.tree.buf, node, b'functions', data, len(data)))
        self.assertRaisesRegex(ValueError, 'current function group', check_wireless_rx, self.tree)

    def test_rx_mode_group_missing_or_ambiguous(self):
        path, = self.tree.resolve('/soc/oplus,virtual_rx', 'oplus,rx_ic_func_group', 1)
        node = self.tree.node(path)
        functions = self.tree.cells(node, 'functions')
        for values in ([x for x in functions if x != 112], functions + [113]):
            data = struct.pack('>' + 'I'*len(values), *values)
            checked(lib.fdt_setprop(self.tree.buf, node, b'functions', data, len(data)))
            self.assertRaisesRegex(ValueError, 'mode selection', check_wireless_rx, self.tree)

    def test_p9415_changed_mode_policy(self):
        path, = self.tree.resolve('/soc/oplus,virtual_rx', 'oplus,rx_ic', 1)
        checked(lib.fdt_delprop(self.tree.buf, self.tree.node(path), b'oplus,support_epp_11w'))
        self.assertRaisesRegex(ValueError, 'receiver binding', check_wireless_rx, self.tree)

    def test_p9415_wrong_address(self):
        path, = self.tree.resolve('/soc/oplus,virtual_rx', 'oplus,rx_ic', 1)
        checked(lib.fdt_setprop(self.tree.buf, self.tree.node(path), b'reg', struct.pack('>I', 0x3c), 4))
        self.assertRaisesRegex(ValueError, 'receiver binding', check_wireless_rx, self.tree)

    def test_wireless_monitor_enabled(self):
        node = self.tree.node(LOCAL_ADC + '/pm8550b_wls_therm')
        checked(lib.fdt_setprop(self.tree.buf, node, b'qcom,adc-tm-type', struct.pack('>I', 1), 4))
        self.assertRaisesRegex(ValueError, 'review ADC monitor allocation', simulate, self.tree, self.spec)

    def test_monitor_mode_changed(self):
        node = self.tree.node(LOCAL_ADC + '/usb_con_therm_adc')
        checked(lib.fdt_setprop(self.tree.buf, node, b'qcom,adc-tm-type', bytes(4), 4))
        self.assertRaisesRegex(ValueError, 'duplicate monitor configuration', duplicate_monitors, self.tree)

    def test_pps_resistance_scope(self):
        # This is only a property location check. Do not calibrate ADC 0x717 with it.
        for index in (3, 7, 11, 15, 19, 23):
            tree = Tree('/input/base2.dtb')
            tree.apply(Tree(f'/input/board{index}.dtbo'))
            prop = 'oplus,pps_rmos_mohm'
            hits = [(tree.path(node).rsplit('/', 1)[-1], tree.cells(node, prop))
                    for node in tree.nodes() if tree.prop(node, prop) is not None]
            expected = [] if index in (3, 15) else [('oplus,pps_charge', [5])]
            self.assertEqual(hits, expected, f'board{index}')

    def test_dma_mode_change(self):
        path = topology(self.tree, self.spec)['wcd_usbss_i2c']
        parent = self.tree.node(path.rsplit('/', 1)[0])
        cells = self.tree.cells(parent, 'dmas')
        cells[5] = cells[11] = 1
        checked(lib.fdt_setprop(self.tree.buf, parent, b'dmas', struct.pack('>12I', *cells), 48))
        self.assertRaisesRegex(ValueError, 'WCD GPI binding', switch_bus, self.tree, path)

    def test_wrong_dma_order(self):
        path = topology(self.tree, self.spec)['wcd_usbss_i2c']
        parent = self.tree.node(path.rsplit('/', 1)[0])
        checked(lib.fdt_setprop(self.tree.buf, parent, b'dma-names', b'rx\0tx\0', 6))
        self.assertRaisesRegex(ValueError, 'WCD GPI binding', switch_bus, self.tree, path)

    def test_olc_override_needs_review(self):
        data = bytes(48) + struct.pack('>Q', 1 << 17)
        checked(lib.fdt_setprop(self.tree.buf, 0, b'track,olc_config', data, len(data)))
        self.assertRaisesRegex(ValueError, 'review OLC masks', olc_defaults, self.tree)

    def test_switch_bus_address_changed(self):
        path = topology(self.tree, self.spec)['wcd_usbss_i2c']
        checked(lib.fdt_setprop(self.tree.buf, self.tree.node(path), b'reg', struct.pack('>I', 15), 4))
        self.assertRaisesRegex(ValueError, 'WCD I2C binding', switch_bus, self.tree, path)

    def test_thermal_binding_to_input_feedback(self):
        node = self.tree.node('/soc/thermal-zones/usb-therm')
        handle, = self.tree.cells(self.tree.node(LOCAL_ADC), 'phandle')
        checked(lib.fdt_setprop(self.tree.buf, node, b'thermal-sensors', struct.pack('>II', handle, 0x717), 8))
        self.assertRaisesRegex(ValueError, 'ADC thermal source', simulate, self.tree, self.spec)

    def test_usb_temperature_scale_redirected(self):
        node = self.tree.node(LOCAL_ADC + '/usb_temp_adc_r')
        checked(lib.fdt_setprop(self.tree.buf, node, b'qcom,scale-fn-type', struct.pack('>I', 25), 4))
        self.assertRaisesRegex(ValueError, 'ADC scale override', simulate, self.tree, self.spec)

    def test_inherited_adc_lookup(self):
        checked(lib.fdt_setprop(self.tree.buf, self.tree.node('/soc'), b'io-channel-ranges', b'', 0))
        self.assertRaisesRegex(ValueError, 'IIO inheritance', simulate, self.tree, self.spec)

    def test_unknown_iio_provider(self):
        node = self.tree.node('/soc/qcom,pmic_glink/qcom,battery_charger')
        refs = self.tree.prop(node, 'io-channels')
        checked(lib.fdt_setprop(self.tree.buf, node, b'io-channels', bytes(4)+refs[4:], len(refs)))
        self.assertRaisesRegex(ValueError, 'IIO provider', simulate, self.tree, self.spec)

    def test_named_adc_added(self):
        node = self.tree.node('/soc/qcom,pmic_glink/qcom,battery_charger')
        names = self.tree.prop(node, 'io-channel-names') + b'vph_pwr\0'
        checked(lib.fdt_setprop(self.tree.buf, node, b'io-channel-names', names, len(names)))
        self.assertRaisesRegex(ValueError, 'named charger ADC', named_feedback, self.tree)

    def test_factory_adc_redirected(self):
        node = self.tree.node('/soc/qcom,pmic_glink/qcom,battery_charger')
        path = self.tree.prop(node, 'qcom,pmic_ftm_vbat')
        checked(lib.fdt_setprop(self.tree.buf, node, b'qcom,pmic_ftm_vph', path, len(path)))
        self.assertRaisesRegex(ValueError, 'factory ADC path', named_feedback, self.tree)

    def test_voltage_divider_changed(self):
        node = self.tree.node(LOCAL_ADC + '/pm8550b_vph_pwr')
        checked(lib.fdt_setprop(self.tree.buf, node, b'qcom,pre-scaling', struct.pack('>II', 1, 2), 8))
        self.assertRaisesRegex(ValueError, 'auxiliary feedback binding', auxiliary_feedback, self.tree)

    def test_charge_feedback_alias(self):
        node = self.tree.node(LOCAL_ADC + '/pm8550b_ichg_fb')
        checked(lib.fdt_setprop(self.tree.buf, node, b'reg', struct.pack('>I', 0x717), 4))
        self.assertRaisesRegex(ValueError, 'auxiliary feedback binding', auxiliary_feedback, self.tree)

    def test_added_dpdm_supply(self):
        paths = topology(self.tree, self.spec)
        node = self.tree.node(paths['dwc3_msm'])
        handle = self.tree.prop(node, 'USB3_GDSC-supply')
        checked(lib.fdt_setprop(self.tree.buf, node, b'dpdm-supply', handle, len(handle)))
        self.assertRaisesRegex(ValueError, 'DPDM notifier', protection_paths, self.tree, paths, [])

    def test_added_pm8008(self):
        paths = topology(self.tree, self.spec)
        compatible = b'qcom,pm8008-regulator\0'
        checked(lib.fdt_setprop(self.tree.buf, self.tree.node('/'), b'compatible', compatible, len(compatible)))
        self.assertRaisesRegex(ValueError, 'PM8008 subscriber', protection_paths, self.tree, paths, [])

    def test_swapped_thermal_channels(self):
        node = self.tree.node('/soc/oplus,mms_wired/oplus,virtual_buck')
        refs = self.tree.prop(node, 'io-channels')
        checked(lib.fdt_setprop(self.tree.buf, node, b'io-channels', refs[8:] + refs[:8], 16))
        self.assertRaisesRegex(ValueError, 'temperature channels', protection_paths, self.tree, {}, [])

    def test_changed_irq_bank(self):
        node = self.tree.node(LOCAL_ADC)
        irq = self.tree.prop(node, 'interrupts')
        checked(lib.fdt_setprop(self.tree.buf, node, b'interrupts', irq[:16] * 2, 32))
        self.assertRaisesRegex(ValueError, 'ADC interrupt banks', protection_paths, self.tree, {}, [])

    def test_ambiguous_discharge_polarity(self):
        path, = self.tree.resolve('/soc/oplus,mms_wired/oplus,virtual_buck', 'pinctrl-3', 1)
        checked(lib.fdt_setprop(self.tree.buf, self.tree.node(path), b'output-high', b'', 0))
        self.assertRaisesRegex(ValueError, 'discharge state', protection_paths, self.tree, {}, [])

    def test_missing_presence_or_duplicate_readback(self):
        group, = self.tree.resolve('/soc/oplus,mms_wired/oplus,virtual_buck', 'oplus,buck_ic_func_group', 1)
        node = self.tree.node(group)
        ids = self.tree.cells(node, 'functions')
        ids[ids.index(200)] = 202
        raw = struct.pack('>%dI' % len(ids), *ids)
        checked(lib.fdt_setprop(self.tree.buf, node, b'functions', raw, len(raw)))
        self.assertRaisesRegex(ValueError, 'presence and suspend functions', simulate, self.tree, self.spec)

    def test_child_discharge_override(self):
        for function in (514, 515):
            self.assertRaisesRegex(ValueError, 'child discharge dispatch', protection_paths,
                                   self.tree, {}, [function])

    def test_disabled_feedback(self):
        self.tree.disable('/soc/qcom,spmi@c42d000/qcom,pmk8550@0/vadc@9000/pm8550b_iin_fb')
        self.assertRaisesRegex(ValueError, 'disabled provider', current_channels, self.tree)

    def test_disabled_feedback_pmic(self):
        self.tree.disable('/soc/qcom,spmi@c42d000/qcom,pm8550b@7')
        self.assertRaisesRegex(ValueError, 'disabled provider', current_channels, self.tree)

    def test_ratiometric_override(self):
        node = self.tree.node(LOCAL_ADC + '/pm8550b_iin_fb')
        checked(lib.fdt_setprop(self.tree.buf, node, b'qcom,ratiometric', b'', 0))
        self.assertRaisesRegex(ValueError, 'channel override', current_channels, self.tree)

    def test_new_feedback_consumer(self):
        handle, = self.tree.cells(self.tree.node(LOCAL_ADC), 'phandle')
        checked(lib.fdt_setprop(self.tree.buf, 0, b'io-channels', struct.pack('>II', handle, 0x717), 8))
        self.assertRaisesRegex(ValueError, 'potential ADC consumer', simulate, self.tree, self.spec)

    def test_disabled_adsp_switch(self):
        self.tree.disable(wired_paths(self.tree)['ufcs_switch'])
        self.assertRaisesRegex(ValueError, 'disabled provider', wired_paths, self.tree)

    def test_wired_limit_change(self):
        node = self.tree.node('/soc/oplus,wired')
        checked(lib.fdt_setprop(self.tree.buf, node, b'oplus_spec,pd-iclmax-ma', struct.pack('>I', 500), 4))
        self.assertRaisesRegex(ValueError, 'wired policy', wired_paths, self.tree)

    def test_aicl_dispatch_mismatch(self):
        parent = '/soc/qcom,pmic_glink/qcom,battery_charger'
        self.assertRaisesRegex(ValueError, 'AICL dispatch mismatch', aicl_policy, self.tree, parent, [245])
        checked(lib.fdt_setprop(self.tree.buf, self.tree.node(parent), b'oplus,usb_aicl_enhance', b'', 0))
        for functions in ([], [245, 245]):
            self.assertRaisesRegex(ValueError, 'AICL dispatch mismatch', aicl_policy, self.tree, parent, functions)

    def test_gauge_redirect(self):
        owner = self.tree.node('/soc/oplus,mms_gauge/oplus,virtual_gauge')
        target = self.tree.node('/soc/oplus,adsp-voocphy')
        checked(lib.fdt_setprop(self.tree.buf, owner, b'oplus,gauge_ic', self.tree.prop(target, 'phandle'), 4))
        self.assertRaisesRegex(ValueError, 'gauge provider changed', wired_paths, self.tree)

    def test_adsp_gauge_disabled(self):
        self.tree.disable('/soc/qcom,pmic_glink/qcom,battery_charger/oplus,adsp_gauge')
        self.assertRaisesRegex(ValueError, 'disabled', wired_paths, self.tree)

    def test_virtual_phy_redirect(self):
        owner = self.tree.node('/soc/oplus,vooc/oplus,virtual_vphy')
        target = self.tree.node('/soc/oplus,ufcs_virtual_cp')
        checked(lib.fdt_setprop(self.tree.buf, owner, b'oplus,vphy_ic', self.tree.prop(target, 'phandle'), 4))
        self.assertRaisesRegex(ValueError, 'VOOC PHY provider changed', wired_paths, self.tree)

    def test_local_phy_selector(self):
        node = self.tree.node('/soc/oplus,adsp-voocphy')
        checked(lib.fdt_setprop(self.tree.buf, node, b'oplus,use_vooc_phy', b'', 0))
        self.assertRaisesRegex(ValueError, 'local VOOC PHY selector', simulate, self.tree, self.spec)

    def test_input_trip_or_shunt_requires_review(self):
        for key in (b'board,ibus-shunt-uohm', b'board,usbin-trip-irq', b'board,iin_rsns_ppm'):
            with self.subTest(key=key):
                self.tree.buf.raw = self.buf
                checked(lib.fdt_setprop(self.tree.buf, self.tree.node(LOCAL_ADC), key, struct.pack('>I', 1), 4))
                self.assertRaisesRegex(ValueError, 'input measurement property', simulate, self.tree, self.spec)

    def test_slave_pump_enabled(self):
        node = self.tree.node('/soc/oplus,adsp-voocphy')
        checked(lib.fdt_setprop(self.tree.buf, node, b'oplus,use_slave_cp', b'', 0))
        self.assertRaisesRegex(ValueError, 'secondary pump binding', simulate, self.tree, self.spec)

    def test_changed_pump_reference(self):
        node = self.tree.node('/soc/oplus,chg_wls')
        target = self.tree.node('/soc/oplus,ufcs_virtual_cp')
        checked(lib.fdt_setprop(self.tree.buf, node, b'oplus,fast_ic', self.tree.prop(target, 'phandle'), 4))
        self.assertRaisesRegex(ValueError, 'pump consumer changed', wired_paths, self.tree)

    def test_connector_policy_added(self):
        node = self.tree.node(UCSI + '/connector')
        checked(lib.fdt_setprop(self.tree.buf, node, b'sink-pdos', struct.pack('>I', 1), 4))
        self.assertRaisesRegex(ValueError, 'connector properties', wired_paths, self.tree)

    def test_disabled_remote_adc(self):
        self.tree.disable('/soc/qcom,pmic_glink_log/qcom,glink-adc')
        self.assertRaisesRegex(ValueError, 'disabled provider', current_channels, self.tree)

    def test_disabled_role_provider(self):
        self.tree.disable(UCSI)
        self.assertRaisesRegex(ValueError, 'disabled provider', board, self.tree, topology(self.tree, self.spec))

    def test_shared_rail_disabled(self):
        paths = topology(self.tree, self.spec)
        supply, = self.tree.resolve(paths[SWITCH], 'vdd-usb-cp-supply', 1)
        self.tree.disable(supply)
        self.assertRaisesRegex(ValueError, 'disabled provider', board, self.tree, paths)

    def test_speed_cap_alone_is_not_peripheral(self):
        paths = topology(self.tree, self.spec)
        self.assertRaisesRegex(ValueError, 'profile mismatch', capped, self.tree, self.spec, paths)

    def test_usb2_storage_must_stay_off(self):
        paths = topology(self.tree, self.spec)
        self.tree.peripheral(self.spec['core'])
        self.assertRaisesRegex(ValueError, 'storage active', capped, self.tree, self.spec, paths)

    def test_missing_phy(self):
        self.tree.disable('/soc/hsphy@88e3000')
        self.assertRaisesRegex(ValueError, 'disabled', topology, self.tree, self.spec)

    def test_wrong_match(self):
        spec = self.spec | {'compatible': self.spec['compatible'] | {'dwc3_msm': 'invalid'}}
        self.assertRaisesRegex(ValueError, 'dwc3_msm', topology, self.tree, spec)

    def test_active_storage(self):
        spec = self.spec | {'disable_in_memory': {}}
        self.assertRaisesRegex(ValueError, 'extra controller', simulate, self.tree, spec)

    def test_wrong_role(self):
        self.tree.peripheral(self.spec['core'])
        self.assertRaisesRegex(ValueError, 'unexpected role', simulate, self.tree, self.spec)


if __name__ == '__main__':
    unittest.main()
