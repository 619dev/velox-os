"""Read board resource declarations and model a speed cap on a RAM copy only."""
from modules import require

GLINK = '/soc/qcom,pmic_glink'
UCSI = GLINK + '/qcom,ucsi'
HS = 'phy_msm_snps_eusb2'
SS = 'phy_msm_ssusb_qmp'
REPEATER = 'repeater_qti_pmic_eusb2'
SWITCH = 'wcd_usbss_i2c'


def enabled(t, path):
    while path:
        require(t.status(path) in (['ok'], ['okay']), 'disabled provider ' + path)
        path = path.rsplit('/', 1)[0]


def board(t, paths):
    wrapper, core = paths['dwc3_msm'], paths['dwc3']
    source = wrapper + '/port/endpoint'
    sink = UCSI + '/connector/port/endpoint'
    for a, b in ((source, sink), (sink, source)):
        enabled(t, a)
        require(t.resolve(a, 'remote-endpoint', 1) == [b], 'broken role graph')
    for path, compat in [(GLINK, 'qcom,pmic-glink'), (UCSI, 'qcom,ucsi-glink'),
                         (paths['extcon'], 'qcom,msm-eud')]:
        require(compat in t.strings(t.node(path), 'compatible'), 'unexpected signaling provider')
    for path in (wrapper, core):
        require(t.prop(t.node(path), 'usb-role-switch') == b'', 'missing role switch')
    require(t.prop(t.node(wrapper), 'qcom,use-eusb2-phy') == b'', 'missing eUSB2')
    require({'dp_hs_phy_irq', 'dm_hs_phy_irq'} <= set(t.strings(t.node(wrapper), 'interrupt-names')),
            'missing DP/DM interrupts')
    require(t.prop(t.node(paths[HS]), 'qcom,port-num') is None, 'unexpected PHY port override')
    switch = paths[SWITCH]
    require(t.strings(t.node(switch), 'nvmem-cell-names') == ['usb_mode'], 'unknown mode cell')
    cell, = t.resolve(switch, 'nvmem-cells', 1)
    enabled(t, cell)
    require(cell.endswith('/sdam@b600/usb-mode@50') and t.cells(t.node(cell), 'reg') == [80, 1],
            'unexpected SDAM range')
    # Keep dummy links separate from regulator consumers. Resolve by phandle, not label.
    supplies, providers = {}, {}
    for key in ('dwc3_msm', 'dwc3', HS, REPEATER, SWITCH, SS):
        path = paths[key]
        for name in t.properties(t.node(path)):
            if not name.endswith('-supply') or name == 'dummy-supply':
                continue
            target, = t.resolve(path, name, 1)
            enabled(t, target)
            node = t.node(target)
            label, = t.strings(node, 'regulator-name')
            info = dict(path=target)
            if 'qcom,gdsc' not in t.strings(node, 'compatible'):
                lo, = t.cells(node, 'regulator-min-microvolt')
                hi, = t.cells(node, 'regulator-max-microvolt')
                require(0 < lo <= hi, 'invalid supply range')
                info['range_uv'] = [lo, hi]
            require(providers.setdefault(label, info) == info, 'ambiguous regulator')
            supplies[key + '/' + name] = label
    require(supplies[REPEATER + '/vdd18-supply'] == supplies[SWITCH + '/vdd-usb-cp-supply'],
            'repeater and switch supply changed')
    require(supplies[HS + '/vdda12-supply'] == supplies[SS + '/core-supply'],
            'shared PHY supply changed')
    return dict(phy_port_override_present=False, supplies=supplies, providers=providers, role_endpoints=[source, sink],
                glink_domain=t.strings(t.node(GLINK), 'qcom,protection-domain'),
                glink_channel=t.strings(t.node(GLINK), 'qcom,pmic-glink-channel'),
                extcon=paths['extcon'], switch_mode_cell=cell,
                hs_clock_hz=t.cells(t.node(wrapper), 'qcom,core-clk-rate-hs'),
                dp_dm_routing_verified=False, vbus_detection_verified=False,
                power_sequence_verified=False, charger_bypass_verified=False)


def capped(t, spec, paths):
    core = spec['core']
    before = board(t, paths)
    t.high_speed(core)
    t.validate()
    require(t.strings(t.node(core), 'maximum-speed') == ['high-speed'] and
            t.strings(t.node(core), 'dr_mode') == ['peripheral'], 'USB2 profile mismatch')
    require(t.resolve(core, 'usb-phy', 2) == [paths[HS], paths[SS]] and
            t.resolve(paths[HS], 'usb-repeater', 1) == [paths[REPEATER]] and
            t.resolve(spec['controller'], 'qcom,wcd_usbss', 1) == [paths[SWITCH]],
            'speed cap changed dependencies')
    require(all(t.status(p) == ['disabled'] for p in spec['disable_in_memory']), 'storage active')
    require(board(t, paths) == before, 'speed cap changed board resources')
    return dict(before, simulated_maximum_speed='high-speed', retained_phy_count=2)
