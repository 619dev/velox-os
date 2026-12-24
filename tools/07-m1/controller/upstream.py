"""Compare selected upstream binding requirements. No DTB is produced."""
import json
from pathlib import Path


def compare(vendor, ref):
    expected = ref['controller']
    paths = vendor['paths']
    for key, address in [('dwc3_msm', expected['address']), ('dwc3', expected['address']),
                         *((name, pair[0]) for name, pair in ref['phys'].items())]:
        if paths[key].rsplit('@', 1)[-1] != address:
            raise ValueError('unexpected address for ' + key)
    host = vendor['dwc3_msm']
    mismatch = [k for k in ('clock-names', 'interrupt-names', 'phy-names')
                if host[k] != expected[k]]
    missing = sorted(set(expected['properties']) - set(host['properties']))
    return dict(vendor=vendor, upstream=ref['reference'], matching_unit_addresses=True,
                switch_match=ref['switch']['compatible'] in vendor['wcd_usbss_i2c']['compatible'],
                controller_match=bool(set(host['compatible']) & set(expected['compatible'])),
                named_resource_mismatches=mismatch, missing_on_vendor_wrapper=missing,
                phy_binding_mismatches=sorted(k for k, (_, compat) in ref['phys'].items()
                                              if compat not in vendor[k]['compatible']),
                direct_replacement_verified=False, board_routing_verified=False,
                independent_usb_verified=False)


def collect(tree, paths):
    ref = json.loads(Path('/board/upstream-usb.json').read_text())
    vendor = {'paths': paths}
    for key in ('dwc3_msm', 'dwc3', *ref['phys']):
        node = tree.node(paths[key])
        vendor[key] = {name: tree.strings(node, name) for name in
                       ('compatible', 'clock-names', 'interrupt-names', 'phy-names')}
        vendor[key]['properties'] = [name for name in ref['controller']['properties'] +
                                    ['usb-phy', 'extcon', 'usb-role-switch', 'qcom,wcd_usbss']
                                    if tree.prop(node, name) is not None]
    switch = tree.node(paths['wcd_usbss_i2c'])
    vendor['wcd_usbss_i2c'] = {'compatible': tree.strings(switch, 'compatible')}
    return compare(vendor, ref)
