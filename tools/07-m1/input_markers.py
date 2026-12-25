"""Literal review triggers in code images only. DTs contain the OCP bindings themselves."""
from device import require

OCP_BINDINGS = (b'oplus,pmic-ocp-device', b'oplus,pmic-ocp-log')
MARKERS = (b'pps_rmos_mohm', b'usbin_current_fault', b'usb_input_ocp', b'vbus_efuse_trip',
           b'ibus_shunt_microohms', b'usbin_sense_gain', b'input_current_rsns',
           b'usbin_overcurrent', b'usb_efuse_fault', b'ibus_ocp_latch', b'vbus_fault_status',
           b'ibus_shunt_ohms', b'usb_rsense_uohm', b'ibus_sense_ratio', b'input_shunt_gain',
           b'usb_in_ocp_status', b'usbin_fault_irq', b'vbus_protection_status',
           b'usbin_rsns', b'ibus_shunt_mohm', b'ibus_calibration_gain', b'input_shunt_microohms',
           b'usbin_ocp_irq', b'vbus_ocp_latch', b'ibus_fault_gpio', b'input_overcurrent_status',
           b'usb_shunt_microohms', b'ibus_rsense_uohm', b'ibus_sense_resistor', b'usb_in_sense_gain',
           b'vbus_ovp_status',
           b'input_ocp_trip', b'usb_in_shunt', b'pm8550b_ibus', b'ibus_calib',
           b'vbus_overcurrent', b'usbin_ocp_status', b'usbin_ovp_trip', b'usb_ocp_fault',
           b'ibus_shunt_uohm', b'ibus_sense_gain', b'input_rsense_uohm', b'vbus_trip_gpio', b'input_rsns_uohm', b'ibus_monitor_gain')


def check_input_markers(lower, source, *, monitor_block=False):
    for marker in MARKERS + (() if monitor_block else OCP_BINDINGS):
        require(marker not in lower, f'review {source} input binding {marker.decode()}')
