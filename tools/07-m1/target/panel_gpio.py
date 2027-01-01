# SPDX-License-Identifier: AGPL-3.0-only
"""Resolve the PJD110 side key through its actual PM8550 GPIO controller."""
from device import require

PDC = "/soc/interrupt-controller@b220000"
BUS = "/soc/qcom,spmi@c42d000"
PMIC = BUS+"/qcom,pm8550@1"
GPIO = PMIC+"/pinctrl@8800"
KEY = "/soc/gpio_keys"
EXTRA = ["qti_regmap_debugfs", "qcom_spmi_pmic", "pinctrl_spmi_gpio"]
PROVIDERS = ((BUS, "qcom,spmi-pmic-arb", "spmi_pmic_arb"),
             (PMIC, "qcom,spmi-pmic", "qcom_spmi_pmic"),
             (GPIO, "qcom,pm8550-gpio", "pinctrl_spmi_gpio"))


def check_links(live):
    require(live == dict(gpio_events=1, driver_matches=1, volume_down_only=1, device_matches=1,
                         unique=True, input_opened=False, native_boot_verified=False, route_matches=True,
                         providers={owner: 1 for _, _, owner in PROVIDERS}), "unverified crDroid key route")


def sequence(base):
    require(len(base) == 65 and base[22] == "spmi_pmic_arb" and
            base[52:54] == ["qcom_pdc", "clk_qcom"] and
            not set(EXTRA).intersection(base) and base[-1] == "msm_drm", "unexpected GPIO insertion point")
    return base[:53] + EXTRA + base[53:]


def route(t, read, config):
    pdc, = t.cells(t.node(PDC), "phandle")
    require(t.cells(t.node(BUS), "interrupts-extended") == [pdc, 1, 4] and
            t.status(PDC) == ["okay"] and "qcom,pdc" in t.strings(t.node(PDC), "compatible"),
            "unexpected SPMI interrupt provider")
    pin = t.node(GPIO)
    button = t.node(KEY+"/vol_up")
    state, = t.resolve(KEY, "pinctrl-0", 1)
    ref, = t.cells(pin, "phandle")
    require(t.cells(button, "linux,input-type") == [1] and
            t.cells(pin, "#gpio-cells") == [2] and t.prop(pin, "gpio-controller") == b"" and
            t.cells(button, "gpios") == [ref, 6, 1] and t.cells(button, "linux,code") == [114] and
            t.cells(button, "debounce-interval") == [15] and state.startswith(GPIO+"/") and
            t.strings(t.node(state), "pins") == ["gpio6"] and t.prop(t.node(state), "input-enable") == b"",
            "different volume-down routing")
    for node, compatible, driver in PROVIDERS:
        require(t.status(node) == ["okay"] and compatible in t.strings(t.node(node), "compatible") and
                compatible.encode()+b"\0" in read(driver), "wrong PM8550 provider")
    require({"CONFIG_SPMI=y", "CONFIG_SPMI_MSM_PMIC_ARB=m", "CONFIG_MFD_SPMI_PMIC=m",
             "CONFIG_PINCTRL_QCOM_SPMI_PMIC=m"} <= set(config.splitlines()), "wrong PMIC configuration")
    return dict(controller="pm8550", interrupt_provider="qcom_pdc", pin=6, active_low=True, debounce_ms=15,
                added_modules=EXTRA, hardware_binding_verified=False)
