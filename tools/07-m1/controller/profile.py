"""Model the USB peripheral profile on transient copies. Never export a DTB."""
import json
from pathlib import Path
from tree import Tree
from upstream import collect
from usb2 import capped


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
    for node in t.nodes():
        names = t.strings(node, 'compatible')
        if any(s == 'qcom,ufshc' or 'sdhci' in s or 'ufshc' in s or s == 'snps,dwc3' for s in names):
            path = t.path(node)
            require(path == core or t.status(path) == ['disabled'], 'extra controller ' + path)
    buck = t.node('/soc/oplus,mms_wired/oplus,virtual_buck')
    return dict(paths=paths, original_storage=original,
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
    for f in sorted(folder.glob('*.dtbo')):
        overlay = Tree(f)
        ids = overlay.cells(0, 'qcom,msm-id')
        require(len(ids) % 2 == 0, 'unpaired msm-id')
        if spec['msm_id'] not in [ids[i:i+2] for i in range(0, len(ids), 2)]:
            continue
        require(spec['platform'] in overlay.strings(0, 'compatible') and
                'waffle' in overlay.strings(0, 'model')[0], 'not waffle')
        variants[f.name] = overlay.cells(0, 'oplus,project-id')
        t = Tree(bases[0])
        t.apply(overlay)
        observed = collect(t, topology(t, spec))
        require(binding is None or binding == observed, 'USB resource mismatch between candidates')
        binding = observed
        result = simulate(t, spec)
        result["usb2"] = capped(t, spec, result["paths"])
        require(common is None or common == result, 'variant mismatch')
        common = result
    require(set(variants) == {f'board{i}.dtbo' for i in (3, 7, 11, 15, 19, 23)}, 'overlay set changed')
    return dict(binding_comparison=binding, base=bases[0].name, candidates=variants, topology=common,
                simulated_dr_mode='peripheral', disabled=sorted(spec['disable_in_memory']),
                active_board_identified=False, hardware_isolation_verified=False)


if __name__ == '__main__':
    print(json.dumps(candidates(Path('/input'), json.loads(Path('/board/usb-lab.json').read_text())),
                     indent=2, sort_keys=True))
