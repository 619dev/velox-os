"""Model the USB peripheral profile on transient copies. Never export a DTB."""
import json
import re
from pathlib import Path
from tree import Tree
from gauge_profile import REVIEWED, gauge_functions
from upstream import collect
from usb2 import UCSI, capped, enabled


def require(ok, why):
    if not ok:
        raise ValueError(why)


def topology(t, spec):
    wrapper, core = spec['controller'], spec['core']
    require('snps,dwc3' in t.strings(t.node(core), 'compatible'), 'wrong IP')
    hs, ss = t.resolve(core, 'usb-phy', 2)
    paths = dict(dwc3_msm=wrapper, phy_msm_snps_eusb2=hs, phy_msm_ssusb_qmp=ss,
                 repeater_qti_pmic_eusb2=t.resolve(hs, 'usb-repeater', 1)[0],
                 wcd_usbss_i2c=t.resolve(wrapper, 'qcom,wcd_usbss', 1)[0])
    for driver, path in paths.items():
        require(spec['compatible'][driver] in t.strings(t.node(path), 'compatible'), driver)
    paths['dwc3'] = core
    paths['extcon'] = t.resolve(wrapper, 'extcon', 1)[0]
    for path in paths.values():
        while path:
            require(t.status(path) in (['ok'], ['okay']), 'disabled ' + path)
            path = path.rsplit('/', 1)[0]
    require(t.strings(t.node(core), 'maximum-speed') == ['super-speed'], 'unexpected speed')
    return paths


LOCAL_ADC = '/soc/qcom,spmi@c42d000/qcom,pmk8550@0/vadc@9000'


def check_wireless_rx(t):
    """Check the merged overlay without inferring probe or runtime selection."""
    wls = '/soc/oplus,chg_wls'
    require([t.path(node) for node in t.nodes() if 'oplus,chg_wls' in t.strings(node, 'compatible')]
            == [wls], 'wireless platform instance count')
    virtual, = t.resolve(wls, 'oplus,rx_ic', 1)
    rx, = t.resolve(virtual, 'oplus,rx_ic', 1)
    group, = t.resolve(virtual, 'oplus,rx_ic_func_group', 1)
    for path in (wls, virtual, rx, group):
        enabled(t, path)
    require(t.strings(t.node(virtual), 'compatible') == ['oplus,virtual_rx']
            and t.cells(t.node(virtual), 'oplus,rx_ic_index') == [0]
            and all(t.cells(t.node(group), 'functions').count(i) == 1 for i in (106, 112, 113)),
            'wireless RX output current function group or mode selection')
    require(rx == '/soc/qcom,qupv3_i2c_geni_se@9c0000/i2c@98c000/oplus,p9415@3b'
            and t.strings(t.node(rx), 'compatible') == ['oplus,rx-p9415']
            and t.prop(t.node(rx), 'oplus,support_epp_11w') == b''
            and t.cells(t.node(rx), 'reg') == [0x3b]
            and t.cells(t.node(rx), 'oplus,ic_index') == [0],
            'wireless P9415 receiver binding')


def impedance_policy(t):
    path = '/soc/oplus,ufcs_charge/oplus,impedance_node/ufcs_input_impedance'
    node = t.node(path)
    require(t.strings(node, 'node_name') == ['ufcs_input'] and
            t.cells(node, 'default_impedance_mohm') == [95] and
            t.cells(node, 'default_curr_ma') == [3000] and
            t.cells(node, 'current_drop_table') == [40, 3000, 90, 3000, 140, 2000, 200, 2000, 260, 0],
            'UFCS input impedance policy')
    return dict(path=path, default_impedance_mohm=95, default_curr_ma=3000, shunt_verified=False)


def named_feedback(t):
    owner = '/soc/qcom,pmic_glink/qcom,battery_charger'
    node = t.node(owner)
    names = t.strings(node, 'io-channel-names')
    require('oplus,hal_sm8350' in t.strings(node, 'compatible') and
            names == ['usb_temp_adc_l', 'usb_temp_adc_r', 'subboard_temp_adc',
                      'batt_con_therm_adc', 'usb_con_therm_adc'], 'review named charger ADC inputs')
    prefix = ('/sys/bus/spmi/drivers/pmic-spmi/0-00/c42d000.qcom,spmi:qcom,pmk8550@0:'
              'vadc@9000/iio:device0/in_voltage_pm8550b_')
    ftm = {}
    for suffix, label in [('vph', 'vph_pwr'), ('vbat', 'vbat_sns_qbg')]:
        key = 'qcom,pmic_ftm_' + suffix
        path = prefix + label + '_input'
        require(t.strings(node, key) == [path], 'review factory ADC path ' + key)
        ftm[key] = path
    return dict(owner=owner, channel_names=names, factory_paths=ftm, factory_reader_verified=False,
                independent_input_verified=False)


def auxiliary_feedback(t):
    channels = {}
    for label, channel, scale in (
            ('pm8550b_ichg_fb', 0x7a1, []), ('pm8550b_vbat_sns_qbg', 0x78f, [1, 3]),
            ('pm8550b_vph_pwr', 0x78e, [1, 3]), ('pm8550_vph_pwr', 0x18e, [1, 3])):
        path = LOCAL_ADC + '/' + label
        enabled(t, path)
        node = t.node(path)
        keys = {'label', 'reg'} | ({'qcom,pre-scaling'} if scale else set())
        require(set(t.properties(node)) == keys and t.strings(node, 'label') == [label]
                and t.cells(node, 'reg') == [channel] and t.cells(node, 'qcom,pre-scaling') == scale,
                'auxiliary feedback binding ' + label)
        channels[label] = dict(channel=channel, pre_scaling=scale, potential_consumers=[],
                               independent_usb_measurement_verified=False)
    return channels


def check_debug_routes(t):
    """Match the opcode 55 bus descriptions without assuming successful probe."""
    root = '/soc/qcom,pmic_glink_log/qcom,pmic_glink_debug'
    require(t.strings(t.node(root), 'compatible') == ['qcom,pmic-glink-debug'],
            'debug transport binding')
    for suffix, bus, kind, child, address in (
            ('spmi@0', 0, [], 'qcom,pm8550b-debug@7', [7, 0]),
            ('i2c@107', 0x107, ['i2c'], 'qcom,smb1502@68', [0x68]),
            ('i2c@107', 0x107, ['i2c'], 'qcom,smb1502@69', [0x69])):
        parent = root + '/' + suffix
        path = parent + '/' + child
        enabled(t, path)
        node = t.node(parent)
        require(t.cells(node, 'reg') == [bus] and t.strings(node, 'qcom,bus-type') == kind
                and t.cells(t.node(path), 'reg') == address
                and t.strings(t.node(path), 'compatible') == ['qcom,' + suffix.split('@')[0] + '-pmic'],
                'debug bus or endpoint changed')


def current_channels(t):
    check_debug_routes(t)
    local = LOCAL_ADC
    remote = '/soc/qcom,pmic_glink_log/qcom,glink-adc'
    channels = {}
    for path, compatible, label, channel in (
            (local, 'qcom,spmi-adc5-gen3', 'pm8550b_iin_fb', 0x717),
            (remote, 'qcom,glink-adc', 'smb1502_1_iin', 0x1076801),
            (remote, 'qcom,glink-adc', 'smb1502_2_iin', 0x1076901)):
        child = path + '/' + label
        enabled(t, child)
        node = t.node(child)
        require(compatible in t.strings(t.node(path), 'compatible') and
                t.strings(node, 'label') == [label] and t.cells(node, 'reg') == [channel],
                'ADC binding ' + label)
        channels[label] = dict(provider=compatible, channel=channel)
        if path == local:
            require(sorted(t.properties(node)) == ['label', 'reg'], 'unexpected ADC channel override')
            pmic = '/soc/qcom,spmi@c42d000/qcom,pm8550b@7'
            enabled(t, pmic)
            sid = channel >> 8
            require(t.cells(t.node(pmic), 'reg') == [sid, 0] and
                    'qcom,spmi-pmic' in t.strings(t.node(pmic), 'compatible'), 'ADC SID mismatch')
            channels[label].update(sid=sid, input_id=channel & 255, pmic=pmic,
                                   channel_overrides=[], direct_io_channel_refs=[])
    return channels


INPUT_MEASUREMENT = re.compile(
    r'(?:iin|usbin|vbus|usb)[-_]?(?:imon|sns|sense|adc|gain|offset|calib|resistor)|'
    r'(?:usbin|vbus|ibus|iin)[-_]?(?:trip[-_]?(?:irq|status)|shunt[-_]?(?:gain|uohm)|rsns[-_]?ppm)|'
    r'(?:sample|sense)[-_]?r(?:[-_]|$)|(?:micro|milli)[-_]?ohm', re.I)


SENSE_KEY = re.compile(r'shunt|sense[-_,]?res|(?:^|[-_,])r[-_]?sense|current[-_]ratio|'
                       r'iin[-_]fb|ibus|input[-_]curr|icl[-_]?max|current[-_]sens|iinlim|r[-_]?sns|'
                       r'sink-pdos|source-pdos|op-sink|current-limit|(?:usb|vbus).*(?:ovp|ocp|curr|icl)', re.I)


def check_gauge_group(t, overlay):
    virtual = '/soc/oplus,mms_gauge/oplus,virtual_gauge'
    group, = t.resolve(virtual, 'oplus,gauge_ic_func_group', 1)
    functions = t.cells(t.node(group), 'functions')
    expected = gauge_functions(overlay)
    charger = t.node('/soc/qcom,pmic_glink/qcom,battery_charger')
    require(t.cells(charger, 'oplus,batt_num') == [2], 'ADSP gauge battery count ' + overlay)
    require(group == '/soc/oplus_chg_core/oplus-gauge/oplus,gauge_groups'
            and all(functions.count(n) == int(n in expected) for n in REVIEWED),
            'virtual gauge child function group ' + overlay)


def pump_paths(t):
    """Follow consumers before interpreting branch current ratings."""
    phy = '/soc/oplus,adsp-voocphy'
    virtual_phy = '/soc/oplus,vooc/oplus,virtual_vphy'
    charger = '/soc/qcom,pmic_glink/qcom,battery_charger'
    gauge = '/soc/oplus,mms_gauge'
    virtual = gauge+'/oplus,virtual_gauge'
    remote = charger+'/oplus,adsp_gauge'
    require(t.resolve(gauge, 'oplus,gauge_ic', 1) == [virtual]
            and t.resolve(virtual, 'oplus,gauge_ic', 1) == [remote]
            and t.cells(t.node(virtual), 'oplus,gauge_ic_index') == [0]
            and t.strings(t.node(virtual), 'compatible') == ['oplus,virtual_gauge']
            and t.cells(t.node(virtual), 'oplus,ic_type') == [13]
            and t.cells(t.node(remote), 'oplus,ic_type') == [12]
            and all(t.cells(t.node(x), 'oplus,ic_index') == [0] for x in (virtual, remote)),
            'gauge provider changed')
    for path in (phy, virtual_phy, charger, gauge, virtual, remote):
        enabled(t, path)
    require(t.strings(t.node(virtual_phy), 'compatible') == ['oplus,virtual_vphy'] and
            t.strings(t.node(phy), 'compatible') == ['oplus,adsp-voocphy'] and
            t.cells(t.node(phy), 'oplus,ic_type') == [16] and t.cells(t.node(phy), 'oplus,ic_index') == [0]
            and t.prop(t.node(charger), 'oplus,voocphy_support') == b'' and
            all(t.resolve(owner, 'oplus,vphy_ic', 1) == [phy] for owner in (virtual_phy, charger)),
            'VOOC PHY provider changed')
    branches = {}
    for owner, prop, virtual, maximum in (
            ('/soc/oplus,chg_wls', 'oplus,fast_ic', '/soc/oplus,virtual_cp', 2500),
            ('/soc/oplus,ufcs_charge', 'oplus,cp_ic', '/soc/oplus,ufcs_virtual_cp', 13700)):
        require(t.resolve(owner, prop, 1) == [virtual], 'pump consumer changed')
        target, = t.resolve(virtual, 'oplus,cp_ic', 1)
        for path in (owner, virtual, target):
            enabled(t, path)
        require(t.cells(t.node(virtual), 'oplus,input_curr_max_ma') == [maximum] and
                'oplus,virtual_cp' in t.strings(t.node(virtual), 'compatible'), 'pump rating changed')
        if prop == 'oplus,fast_ic':
            require(t.strings(t.node(target), 'compatible') == ['oplus,cp-hl7227'] and
                    t.cells(t.node(target), 'reg') == [0x51], 'wireless pump changed')
        else:
            require(target == '/soc/qcom,pmic_glink/qcom,battery_charger/oplus,adsp_mos',
                    'UFCS pump changed')
        branches[owner] = dict(reference=prop, virtual=virtual, target=target, input_curr_max_ma=maximum)
    return branches


def wired_paths(t):
    ufcs = '/soc/oplus,ufcs_charge'
    wired = '/soc/oplus,wired'
    target, = t.resolve(ufcs, 'oplus,dpdm_switch_ic', 1)
    for path in (ufcs, target, wired):
        enabled(t, path)
    parent = target.rsplit('/', 1)[0]
    require(target == '/soc/qcom,pmic_glink/qcom,battery_charger/oplus,adsp_dpdm_switch'
            and t.cells(t.node(target), 'oplus,ic_type') == [22]
            and t.strings(t.node(parent), 'compatible') == ['oplus,hal_sm8350'], 'UFCS switch binding')
    limits = {mode: t.cells(t.node(wired), 'oplus_spec,' + mode + '-iclmax-ma')
              for mode in ('pd', 'qc')}
    require(limits == {'pd': [2000], 'qc': [2000]}, 'wired policy changed')
    connector = UCSI + '/connector'
    require(not list(t.properties(t.node(connector))), 'review UCSI connector properties')
    return dict(pumps=pump_paths(t), connector_properties=[], physical_split_verified=False,
                ufcs_switch=target, virtual_switch_nodes=[], policy_max_ma=limits,
                effective_limit_verified=False, candidate_properties={})


def protection_paths(t, paths, functions):
    """Report local sensing, discharge and OCP references without driving pins."""
    spmi = LOCAL_ADC.rsplit('/', 2)[0]
    adc = t.node(LOCAL_ADC)
    require('qcom,spmi-pmic-arb' in t.strings(t.node(spmi), 'compatible') and
            t.cells(t.node(spmi), '#interrupt-cells') == [4] and
            t.prop(t.node(spmi), 'interrupt-controller') == b'', 'ADC interrupt controller')
    for child in (LOCAL_ADC, LOCAL_ADC.rsplit('/', 1)[0]):
        require(t.prop(t.node(child), 'interrupt-parent') is None and
                t.prop(t.node(child), 'interrupts-extended') is None, 'ADC interrupt override')
    banks = t.cells(adc, 'reg')
    irqs = t.cells(adc, 'interrupts')
    require(banks == [0x9000, 0x9100] and t.strings(adc, 'interrupt-names') == ['adc-sdam0', 'adc-sdam1']
            and irqs == [0, 0x90, 1, 1, 0, 0x91, 1, 1], 'ADC interrupt banks')
    virtual = '/soc/oplus,mms_wired/oplus,virtual_buck'
    buck = t.node(virtual)
    names = ['usb_temp_adc_l', 'usb_temp_adc_r']
    channels = [0x74b, 0x749]
    handle, = t.cells(adc, 'phandle')
    require(t.strings(buck, 'io-channel-names') == names and
            t.cells(buck, 'io-channels') == [handle, channels[0], handle, channels[1]], 'temperature channels')
    for name, channel in zip(names, channels):
        child = LOCAL_ADC + '/' + name
        enabled(t, child)
        require(t.cells(t.node(child), 'reg') == [channel] and
                t.strings(t.node(child), 'label') == [name], 'temperature binding')
    provider = spmi + '/qcom,pm8550vs@4/pinctrl@8800'
    pin, = t.cells(t.node(provider), 'phandle')
    require(t.cells(buck, 'oplus,dischg-gpio') == [pin, 6, 0], 'discharge GPIO')
    for index, state, level in [(2, 'dischg_enable', 'high'), (3, 'dischg_disable', 'low')]:
        path, = t.resolve(virtual, 'pinctrl-' + str(index), 1)
        enabled(t, path)
        node = t.node(path)
        require(t.strings(buck, 'pinctrl-names')[index:index+1] == [state] and
                path == provider + '/' + state and t.strings(node, 'pins') == ['gpio6'] and
                sorted(k for k in t.properties(node) if k.startswith('output-')) == ['output-' + level],
                'discharge state')
    require(not {514, 515}.intersection(functions), 'review child discharge dispatch')
    wired = t.node('/soc/oplus,mms_wired')
    require(t.prop(wired, 'oplus,support_usbtemp_protect_v2') == b'', 'temperature protection flag')
    bcl = spmi + '/qcom,pm8550b@7/bcl@4700'
    ocp = '/soc/regulator-ocp-notifier'
    for path, compat in [(bcl, 'qcom,bcl-v5'), (ocp, 'qcom,regulator-ocp-notifier')]:
        enabled(t, path)
        require(compat in t.strings(t.node(path), 'compatible'), 'protection binding')
    logs = t.strings(t.node(ocp), 'nvmem-cell-names')
    require(logs == ['ocp_log', 'alarm_log'], 'OCP logs')
    vendor_log = '/soc/oplus-ocp-state-log'
    pmk = spmi+'/qcom,pmk8550@0'
    log, alarm = t.resolve(ocp, 'nvmem-cells', 2)
    require(t.strings(t.node(vendor_log), 'compatible') == ['oplus,pmic-ocp-log'] and
            t.strings(t.node(vendor_log), 'nvmem-cell-names') == ['ocp_log'] and
            t.resolve(vendor_log, 'nvmem-cells', 1) == [log] and
            log == pmk+'/sdam@7000/ocp-log@76' and t.cells(t.node(log), 'reg') == [0x76, 6] and
            alarm == pmk+'/sdam@7100/alarm-log@76', 'review shared OCP log')
    # Search all consumers, including disabled nodes and differently named aliases.
    log_ref = t.cells(t.node(ocp), 'nvmem-cells')[0]
    require({t.path(n) for n in t.nodes() if log_ref in t.cells(n, 'nvmem-cells')} ==
            {ocp, vendor_log}, 'unexpected OCP cell reference')
    for path, compatible, label, suffix, offset in [
            ('/soc/reboot_reason', 'qcom,reboot-reason', 'restart_reason', 'restart@48', 0x48),
            ('/soc/qcom,gpu-dump-skip-cdev', 'qcom,gpu-dump-skip-cdev', 'wr_thermal_flag', 'wr_thermal-flag@58', 0x58)]:
        node = t.node(path)
        cell = pmk+'/sdam@7100/'+suffix
        require(t.strings(node, 'compatible') == [compatible] and t.strings(node, 'nvmem-cell-names') == [label]
                and t.resolve(path, 'nvmem-cells', 1) == [cell] and t.cells(t.node(cell), 'reg') == [offset, 1]
                and t.cells(t.node(pmk+'/sdam@7100'), 'reg') == [0x7100], 'review NVMEM writer target')
    writer_names = {name for n in t.nodes() for key in ('nvmem-cell-names', 'nvmem-names')
             for name in t.strings(n, key)}
    require(writer_names.isdisjoint({'oplus_soc_backup', 'pbs_sdam', 'hap_cl_brake', 'ibb_spur_sqm_timer'}) and
            not any(name.startswith('amoled-ecm-sdam') for name in writer_names) and
            not t.cells(buck, 'nvmem-cells'), 'additional NVMEM writer binding')
    devices = {t.path(n): t.resolve(t.path(n), 'nvmem', len(t.cells(n, 'nvmem')))
               for n in t.nodes() if t.cells(n, 'nvmem')}
    require(not any(pmk+'/sdam@7000' in providers for providers in devices.values()),
            'direct OCP bank reference')
    for path, labels, banks_expected in [
            (spmi+'/qcom,pm8550b@7/qcom,hv-haptics@f000', ['hap_cfg_sdam'], [0x9d00]),
            (spmi+'/qcom,pm8550@1/pwms@e800', ['lpg_chan_sdam', 'lut_sdam'], [0x8400, 0x8500])]:
        require(t.strings(t.node(path), 'nvmem-names') == labels and
                devices.get(path) == [pmk+f'/sdam@{bank:x}' for bank in banks_expected] and
                all(t.cells(t.node(p), 'reg') == [b] for p, b in zip(devices[path], banks_expected)),
                'review direct NVMEM provider')
    # Keep the production bus distinct from similarly named debug mirrors.
    for sid, model in [(0, 'pmk8550'), (7, 'pm8550b')]:
        for bus, suffix in [(spmi, ''), ('/soc/qcom,spmi-debug@10b14000', '-debug')]:
            node = t.node(f'{bus}/qcom,{model}{suffix}@{sid}')
            require(t.cells(node, 'reg') == [sid, 0] and
                    t.strings(node, 'compatible') == ['qcom,spmi-pmic'], 'PMIC SID mirror mismatch')
    parent = t.node(pmk)
    require(t.strings(parent, 'compatible') == ['qcom,spmi-pmic'] and t.cells(parent, 'reg') == [0, 0]
            and t.prop(parent, 'qcom,can-sleep') is None, 'PMK8550 regmap selection')
    require(not any('pps_input' in t.strings(n, 'node_name') for n in t.nodes()), 'PPS input impedance node')
    sdam = t.node(pmk+'/sdam@7000')
    require('qcom,spmi-sdam' in t.strings(sdam, 'compatible') and t.cells(sdam, 'reg') == [0x7000],
            'OCP SDAM provider')
    device = t.node(pmk+'/oplus-ocp-dev@8200')
    require(t.strings(device, 'compatible') == ['oplus,pmic-ocp-device'] and
            t.cells(device, 'reg') == [0x8200] and t.prop(device, 'oplus-ocp-device') == b'',
            'review PMK8550 OCP device')
    rails = {}
    for driver in ('phy_msm_snps_eusb2', 'repeater_qti_pmic_eusb2', 'wcd_usbss_i2c'):
        for prop in t.properties(t.node(paths[driver])):
            if prop.endswith('-supply') and prop != 'dummy-supply':
                target, = t.resolve(paths[driver], prop, 1)
                label, = t.strings(t.node(target), 'regulator-name')
                rails[label] = t.cells(t.node(target), 'phandle')
    refs = {k: t.cells(t.node(ocp), k) for k in t.properties(t.node(ocp)) if k.endswith('-supply')}
    require(t.prop(t.node(paths['dwc3_msm']), 'dpdm-supply') is None, 'review DPDM notifier')
    require(not any(b'pm8008' in (t.prop(n, 'compatible') or b'') for n in t.nodes()),
            'review PM8008 subscriber')
    return dict(pmic_nodes=[pmk, spmi+'/qcom,pm8550b@7'], remote_model_verified=False,
                pmk_can_sleep_property=False, pps_input_node_present=False, dpdm_supply_present=False, pm8008_compatible_present=False, adc_banks=banks, irq_specifiers=[irqs[:4], irqs[4:]], usb_temperature=dict(zip(names, channels)),
                discharge_provider=provider, gpio=6, enable_high=True, child_discharge_ids=[],
                bcl=bcl, ocp_logs=logs, shared_ocp_log=log, ocp_rail_refs={k: sorted(p for p, v in refs.items() if v == h)
                                                    for k, h in rails.items()},
                independent_input_protection_verified=False, physical_shunt_verified=False)


def aicl_policy(t, parent, functions):
    value = t.prop(t.node(parent), 'oplus,usb_aicl_enhance')
    require(value in (None, b''), 'unexpected AICL flag value')
    require(functions.count(245) == int(value is not None), 'AICL dispatch mismatch')
    return dict(enhance=value is not None, function_245_declared=245 in functions)


def duplicate_monitors(t):
    groups = {}
    for zone, channel, labels in [('usb-therm', 0x747, ['usb_con_therm_adc', 'pm8550b_usb_therm']),
                                  ('batt-therm', 0x744, ['batt_con_therm_adc', 'pm8550b_batt_therm'])]:
        path = '/soc/thermal-zones/' + zone
        enabled(t, path)
        handle, = t.cells(t.node(LOCAL_ADC), 'phandle')
        require(t.cells(t.node(path), 'thermal-sensors') == [handle, channel], 'thermal zone ID')
        for label in labels:
            child = LOCAL_ADC + '/' + label
            enabled(t, child)
            node = t.node(child)
            require(t.cells(node, 'reg') == [channel] and t.cells(node, 'qcom,adc-tm-type') == [1]
                    and t.cells(node, 'qcom,pre-scaling') == [1, 1]
                    and t.cells(node, 'qcom,hw-settle-time') == [200]
                    and t.prop(node, 'qcom,ratiometric') == b'', 'duplicate monitor configuration')
        groups[zone] = dict(sensor_id=channel, declarations=labels, runtime_count_verified=False)
    return groups


def switch_bus(t, switch):
    parent = switch.rsplit('/', 1)[0]
    enabled(t, parent)
    require(t.strings(t.node(parent), 'compatible') == ['qcom,i2c-geni'] and
            t.cells(t.node(switch), 'reg') == [14], 'WCD I2C binding')
    provider = '/soc/qcom,gpi-dma@a00000'
    node = t.node(provider)
    handles = t.cells(node, 'phandle')
    require(len(handles) == 1 and t.cells(node, '#dma-cells') == [5] and
            t.strings(node, 'compatible') == ['qcom,gpi-dma'] and
            t.strings(t.node(parent), 'dma-names') == ['tx', 'rx'] and
            t.cells(t.node(parent), 'dmas') == handles + [0, 3, 3, 64, 0] + handles + [1, 3, 3, 64, 0],
            'WCD GPI binding')
    dma = t.cells(t.node(parent), 'dmas')
    return dict(channel_flags=[dma[5], dma[11]], controller=parent, compatible='qcom,i2c-geni', address=14, dma_provider=provider)


def olc_defaults(t):
    require(all(t.prop(n, 'track,olc_config') is None for n in t.nodes()), 'review OLC masks')
    return dict(property_present=False)


def simulate(t, spec):
    core = spec['core']
    paths = topology(t, spec)
    require(t.strings(t.node(core), 'dr_mode') == ['otg'], 'unexpected role')
    original = {}
    for path, compat in spec['disable_in_memory'].items():
        require(compat in t.strings(t.node(path), 'compatible'), 'wrong storage node')
        original[path] = t.status(path)[0]
        t.disable(path)
    t.peripheral(core)
    t.validate()
    require(topology(t, spec) == paths, 'USB topology changed')
    require(t.strings(t.node(core), 'dr_mode') == ['peripheral'], 'role mismatch')
    for path in original:
        require(t.status(path) == ['disabled'], 'storage active')
    generic_phys, vbus_refs = [], []
    routes = wired_paths(t)
    channels = current_channels(t)
    adc = t.node(LOCAL_ADC)
    require(t.cells(adc, '#io-channel-cells') == [1], 'ADC specifier width')
    handle, = t.cells(adc, 'phandle')
    auxiliary = auxiliary_feedback(t)
    feedback = channels['pm8550b_iin_fb']
    iio = dict(ranges=[], consumers={})
    thermal = dict(zones={}, monitors={}, scales={})
    require(t.cells(adc, '#thermal-sensor-cells') == [1], 'ADC thermal specifier')
    for node in t.nodes():
        sensors = t.cells(node, 'thermal-sensors')
        if handle in sensors:
            require(len(sensors) == 2 and sensors[0] == handle and sensors[1] not in
                    (0x717, 0x7a1, 0x78e, 0x78f, 0x18e), 'review ADC thermal source')
            thermal['zones'][t.path(node)] = sensors[1]
        if t.prop(node, 'qcom,adc-tm-type') is not None:
            path = t.path(node)
            require(path.startswith(LOCAL_ADC+'/'), 'review thermal monitor')
            enabled(t, path)
            channel, = t.cells(node, 'reg')
            kind, = t.cells(node, 'qcom,adc-tm-type')
            thermal['monitors'][path.split('/')[-1]] = [channel, kind]
        if t.prop(node, 'qcom,scale-fn-type') is not None:
            require(t.cells(node, 'qcom,scale-fn-type') == [5], 'review ADC scale override')
            thermal['scales'][t.path(node)] = 5
        refs = t.cells(node, 'io-channels')
        for provider, channel in zip(refs, refs[1:]):
            if provider == handle:
                for item in auxiliary.values():
                    if item['channel'] == channel:
                        item['potential_consumers'].append(t.path(node))
        require((handle, feedback['channel']) not in zip(refs, refs[1:]),
                'review potential ADC consumer')
        if t.prop(node, 'io-channel-ranges') is not None:
            require(t.path(node) == LOCAL_ADC and t.prop(node, 'io-channel-ranges') == b'',
                    'review IIO inheritance')
            iio['ranges'].append(t.path(node))
        if t.prop(node, 'io-channels') is not None:
            labels = t.strings(node, 'io-channel-names')
            require(labels and len(refs) == 2*len(labels) and refs[::2] == [handle]*len(labels),
                    'review IIO provider')
            iio['consumers'][t.path(node)] = list(zip(labels, refs[1::2]))
        names = t.strings(node, 'compatible')
        require('vph_pwr_voltage_sub' not in t.strings(node, 'io-channel-names'),
                'review device_info voltage source')
        require(t.prop(node, 'oplus,use_vooc_phy') is None, 'review local VOOC PHY selector')
        require(not any('8547' in name.lower() for name in names) and
                t.prop(node, 'oplus,use_slave_cp') is None, 'review secondary pump binding')
        require('oplus,virtual_dpdm_switch' not in names, 'review virtual DPDM binding')
        keys = []
        for key in t.properties(node):
            if INPUT_MEASUREMENT.search(key):
                raise ValueError('review input measurement property ' + t.path(node) + '/' + key)
            if SENSE_KEY.search(key):
                keys.append(key)
        keys.sort()
        # This one reviewed boolean varies by overlay. Compare every other key as before.
        if keys and 'oplus,usb_aicl_enhance' in keys and t.path(node) == '/soc/qcom,pmic_glink/qcom,battery_charger':
            keys.remove('oplus,usb_aicl_enhance')
        if keys:
            routes['candidate_properties'][t.path(node)] = keys
        if 'usb-nop-xceiv' in names:
            generic_phys.append(t.path(node))
        if t.prop(node, 'vbus-supply') is not None:
            vbus_refs.append(t.path(node))
        if any(s == 'qcom,ufshc' or 'sdhci' in s or 'ufshc' in s or s == 'snps,dwc3' for s in names):
            path = t.path(node)
            require(path == core or t.status(path) == ['disabled'], 'extra controller ' + path)
    check_wireless_rx(t)
    virtual = '/soc/oplus,mms_wired/oplus,virtual_buck'
    buck = t.node(virtual)
    target, = t.resolve(virtual, 'oplus,buck_ic', 1)
    enabled(t, virtual)
    enabled(t, target)
    parent = target.rsplit('/', 1)[0]
    group, = t.resolve(virtual, 'oplus,buck_ic_func_group', 1)
    enabled(t, group)
    functions = t.cells(t.node(group), 'functions')
    require(all(functions.count(i) == 1 for i in (205, 206)), 'missing or ambiguous ICL support')
    require(functions.count(211) == 1, 'input current function missing')
    power_ids = list(range(200, 205))
    require(all(functions.count(i) == 1 for i in power_ids), 'review presence and suspend functions')
    supply = dict(power_ids=power_ids, input_current_id=211, soccp_support=t.prop(t.node(parent), 'oplus,soccp_support') is not None,
                  function_group=group, icl_ids=[205, 206], target=target, parent_compatible=t.strings(t.node(parent), 'compatible'),
                  index=t.cells(buck, 'oplus,buck_ic_index'),
                  ratio=t.cells(buck, 'oplus,buck_ic_current_ratio'), runtime_dispatch_verified=False)
    require(iio['ranges'] == [LOCAL_ADC] and len(iio['consumers']) == 10 and
            sum(map(len, iio['consumers'].values())) == 15, 'review IIO inventory')
    require(len(thermal['zones']) == 11 and len(thermal['monitors']) == 13 and
            sorted(thermal['zones'].values()) == sorted({v[0] for v in thermal['monitors'].values()}),
            'review ADC thermal inventory')
    types = [v[1] for v in thermal['monitors'].values()]
    capacity = 8 * len(t.cells(adc, 'reg')) - 1
    require(sorted(types) == [0] + [1]*12 and thermal['monitors'].get('pm8550b_wls_therm') == [0x749, 0]
            and capacity == 15, 'review ADC monitor allocation')
    thermal['allocation'] = dict(capacity=capacity, counted=types.count(1), skipped=['pm8550b_wls_therm'])
    thermal['duplicate_groups'] = duplicate_monitors(t)
    return dict(olc=olc_defaults(t), switch_bus=switch_bus(t, paths['wcd_usbss_i2c']), thermal_adc=thermal, iio=iio, named_feedback=named_feedback(t), auxiliary_feedback=auxiliary, ufcs_impedance=impedance_policy(t),
                protection=protection_paths(t, paths, functions),
                aicl=aicl_policy(t, parent, functions), wired_paths=routes, current_channels=channels, paths=paths, original_storage=original, virtual_buck=supply,
                generic_phy_nodes=generic_phys, vbus_supply_consumers=vbus_refs,
                virtual_buck_nvmem_cells=t.cells(buck, 'nvmem-cells'),
                role_switch_property=t.prop(t.node(core), 'usb-role-switch') is not None)


def candidates(folder, spec):
    bases = []
    for f in sorted(folder.glob('*.dtb')):
        t = Tree(f)
        if t.strings(0, 'compatible') == [spec['platform']] and t.cells(0, 'qcom,msm-id') == spec['msm_id']:
            bases.append(f)
    require(len(bases) == 1, 'ambiguous SoC')
    variants, common, binding = {}, None, None
    aicl = {}
    for f in sorted(folder.glob('*.dtbo')):
        overlay = Tree(f)
        # The OCP read option in these overlays belongs to the Iris display
        # configuration. Revisit any new occurrence before classifying it.
        ocp = [(overlay.path(n), overlay.cells(n, 'pxlw,ocp_read_by_i2c'))
               for n in overlay.nodes() if overlay.prop(n, 'pxlw,ocp_read_by_i2c') is not None]
        require(len(ocp) == 1 and ocp[0][1] == [1] and re.fullmatch(
            r'/fragment@[0-9]+/__overlay__/pxlw/pxlw,mdss_iris_cfg_AA545_P_3_A0005_dsc_cmd',
            ocp[0][0]), 'review OCP read property owner in ' + f.name)
        ids = overlay.cells(0, 'qcom,msm-id')
        require(len(ids) % 2 == 0, 'unpaired msm-id')
        if spec['msm_id'] not in [ids[i:i+2] for i in range(0, len(ids), 2)]:
            continue
        require(spec['platform'] in overlay.strings(0, 'compatible') and
                'waffle' in overlay.strings(0, 'model')[0], 'not waffle')
        variants[f.name] = overlay.cells(0, 'oplus,project-id')
        t = Tree(bases[0])
        t.apply(overlay)
        check_gauge_group(t, f.name)
        observed = collect(t, topology(t, spec))
        require(binding is None or binding == observed, 'USB resource mismatch between candidates')
        binding = observed
        result = simulate(t, spec)
        result["usb2"] = capped(t, spec, result["paths"])
        aicl[f.name] = result.pop('aicl')
        require(common is None or common == result, 'variant mismatch')
        common = result
    require(set(variants) == {f'board{i}.dtbo' for i in (3, 7, 11, 15, 19, 23)}, 'overlay set changed')
    return dict(aicl_by_overlay=aicl, binding_comparison=binding, base=bases[0].name, candidates=variants, topology=common,
                simulated_dr_mode='peripheral', disabled=sorted(spec['disable_in_memory']),
                active_board_identified=False, hardware_isolation_verified=False)


if __name__ == '__main__':
    print(json.dumps(candidates(Path('/input'), json.loads(Path('/board/usb-lab.json').read_text())),
                     indent=2, sort_keys=True))
