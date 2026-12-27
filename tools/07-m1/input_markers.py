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
           b'vbus_ovp_status', b'usb_in_ocp_latch', b'ibus_trip_status', b'vbus_fault_irq',
           b'usbin_rsense_mohm', b'ibus_shunt_gain', b'usbin_sense_microohms',
           b'input_ocp_trip', b'usb_in_shunt', b'pm8550b_ibus', b'ibus_calib',
           b'vbus_overcurrent', b'usbin_ocp_status', b'usbin_ovp_trip', b'usb_ocp_fault',
           b'ibus_shunt_uohm', b'ibus_sense_gain', b'input_rsense_uohm', b'vbus_trip_gpio', b'input_rsns_uohm', b'ibus_monitor_gain',
           b'usb_in_trip_status', b'ibus_ocp_gpio', b'usbin_efuse_status', b'vbus_ocp_feedback',
           b'usbin_shunt_gain', b'ibus_rsns_microohms', b'usb_input_sense_mohm',
           b'usbin_ocp_feedback', b'usb_in_efuse_fault', b'ibus_trip_latch', b'vbus_protect_gpio',
           b'usbin_rsns_uohm', b'ibus_gain_ppm', b'usb_shunt_resistance',
           b'usbin_ocp_latched', b'vbus_efuse_status', b'ibus_ocp_feedback', b'usb_in_fault_gpio',
           b'usb_in_sense_uohm', b'ibus_shunt_ratio', b'usbin_adc_gain_ppm',
           b'usb_in_shunt_uohm', b'ibus_adc_scale_ppm', b'usbin_shunt_ratio', b'vbus_efuse_latch',
           b'usb_ocp_feedback', b'usbin_ocp_trip_gpio', b'ibus_shunt_uohms', b'usbin_sense_gain_ppm',
           b'vbus_ocp_readback', b'vbus_efuse_feedback', b'input_ocp_latched',
           b'usbin_ocp_latch_status', b'usb_efuse_readback', b'vbus_shunt_uohms',
           b'ibus_sense_gain_ppm', b'usb_input_rsense_uohm',
           b'usbin_shunt_microohms', b'vbus_current_gain_ppm', b'usb_in_efuse_readback',
           b'ibus_ocp_latch_status', b'usbin_trip_status',
           b'usb_in_ocp_readback', b'ibus_shunt_milliohm', b'usbin_current_gain_ppm',
           b'vbus_fuse_fault_gpio', b'usb_input_shunt_microohms',
           b'vbus_rsense_uohm', b'ibus_shunt_gain_ppm', b'usbin_efuse_trip',
           b'usb_input_ocp_latch', b'ibus_fault_readback',
           b'usb_shunt_gain_ppm', b'vbus_shunt_microohms', b'usbin_ocp_trip_status',
           b'ibus_efuse_feedback', b'usb_in_current_sense_uohm',
           b'usbin_shunt_uohms', b'vbus_rsense_microohms', b'usb_in_efuse_trip',
           b'ibus_ocp_readback', b'usb_input_trip_latch', b'vbus_shunt_gain_ppm',
           b'usbin_ocp_feedback', b'ibus_trip_readback', b'usb_input_efuse_status',
           b'usbin_overcurrent_latched', b'vbus_efuse_readback', b'usb_in_trip_status',
           b'ibus_shunt_resistance_uohm', b'vbus_sense_resistor_uohm', b'usb_input_gain_ppm',
           b'usb_in_ocp_latched', b'usbin_rsense_microohms', b'vbus_trip_gpio_status',
           b'usbin_ocp_irq_status', b'ibus_ocp_latch_count', b'vbus_shunt_resistance_uohm',
           b'usb_in_ocp_irq_status', b'usbin_efuse_trip', b'vbus_sense_resistor_microohms',
           b'usbin_efuse_irq', b'vbus_ocp_latch_count', b'usb_in_shunt_cal_uohm',
           b'usbin_ocp_trip_count', b'usb_in_efuse_status', b'ibus_shunt_calibration_uohm',
           b'vbus_ocp_irq_status', b'usb_in_ocp_count', b'usbin_shunt_resistance_uohm',
           b'usb_input_ocp_irq', b'vbus_fault_latched', b'ibus_shunt_gain_ppm',
           b'usbin_ocp_latch_status', b'ibus_fault_counter', b'usb_in_rsense_uohm',
           b'ibus_trip_counter', b'vbus_ocp_event_count', b'usbin_shunt_calibration_ppm',
           b'usbin_ocp_readback', b'ibus_sense_resistor_uohm', b'vbus_ocp_asserted',
           b'ibus_gain_calibration_ppm', b'usbin_shunt_resistor_uohm', b'vbus_trip_readback',
           b'vbus_efuse_fault_status', b'ibus_rsense_microohms',
           b'vbus_shunt_uohms', b'ibus_sense_calibration', b'usb_in_rsense_microohm',
           b'usbin_ocp_irq_status', b'vbus_efuse_tripped', b'usb_input_ocp_counter',
           b'ibus_rsense_nanohms', b'vbus_shunt_gain_cal', b'usbin_sense_resistor_uohm',
           b'usbin_ocp_rt_sts', b'vbus_efuse_fault_n', b'ibus_shunt_cal_ppm',
           b'usb_in_sns_resistor', b'ibus_sense_resistor_nohm',
           b'usb_in_overcurrent_irq', b'vbus_ocp_irq_status', b'usbin_efuse_latched',
           b'ibus_shunt_nanohms', b'usb_input_sense_gain_ppm', b'vbus_rsns_milliohm',
           b'usb_in_ocp_raw_status', b'vbus_fault_latched', b'ibus_trip_irq',
           b'usbin_shunt_nohm', b'ibus_rsns_cal_ppm', b'usb_in_current_sense_ratio',
           b'usbin_ocp_latch_sts', b'vbus_efuse_trip_irq', b'usb_in_fault_readback',
           b'ibus_shunt_resistance_uohm', b'usbin_rsns_scale', b'vbus_isense_gain_ppm',
           b'usbin_ocp_irq_latched', b'vbus_trip_status_raw', b'usb_in_efuse_status',
           b'ibus_shunt_ratio_ppm', b'usbin_rsense_scale', b'usb_in_shunt_uohm',
           b'usbin_ocp_latched_irq', b'vbus_efuse_fault_irq', b'usb_in_ocp_rt_status',
           b'ibus_shunt_gain_ppm', b'usbin_rsense_nohm', b'usb_in_sense_ratio_ppm',
           b'usbin_efuse_irq_status', b'vbus_ocp_raw_irq', b'ibus_trip_latched',
           b'usb_in_rsns_uohm', b'ibus_sense_scale_ppm', b'usbin_shunt_gain_ppm',
           b'ibus_ocp_trip_count', b'vbus_isense_resistor_nohm',
           b'usb_input_trip_latched', b'vbus_trip_irq_count', b'ibus_sns_resistor_uohm',
           b'usb_input_shunt_gain_ppm')


# Collapse separators inside identifiers only. NUL and whitespace still
# separate distinct strings, including raw and inflated DLKM views.
_COMPACT = tuple((marker, marker.translate(None, b'-_')) for marker in MARKERS + OCP_BINDINGS)


def check_input_markers(lower, source, *, monitor_block=False):
    compact = lower.translate(None, b'-_')
    for marker, alias in _COMPACT:
        if monitor_block and marker in OCP_BINDINGS:
            continue
        require(alias not in compact, f'review {source} input binding {marker.decode()}')
