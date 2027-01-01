// SPDX-License-Identifier: GPL-2.0-only
// Diagnostic overlay for the pinned arm64 setup.c, not a production boot path.
#include <linux/of.h>
#include <linux/pm.h>

// Parsing a copy leaves VELOX_RUN available to the strict PID 1 on
// negative controls. Registering it with early_param would consume it.
static char vx_cmd[COMMAND_LINE_SIZE] __initdata;

static const char *__init vx_request(void)
{
	char *args, *key, *value, *run = NULL, *early = NULL;

	if (strscpy(vx_cmd, boot_command_line, sizeof(vx_cmd)) < 0)
		return NULL;
	args = skip_spaces(vx_cmd);
	while (*args) {
		args = next_arg(args, &key, &value);
		if (!strcmp(key, "--"))
			return NULL;
		if (strcmp(key, "VELOX_RUN") && strcmp(key, "VELOX_EARLY"))
			continue;
		if (!value || strlen(value) != 32 ||
		    strspn(value, "0123456789abcdef") != 32)
			return NULL;
		if (!strcmp(key, "VELOX_RUN")) {
			if (run)
				return NULL;
			run = value;
		} else {
			if (early)
				return NULL;
			early = value;
		}
	}
	return run && early && !strcmp(run, early) ? run : NULL;
}

static void __init vx_after_psci(void)
{
	struct device_node *np;
	const char *method, *run = vx_request();
	u32 id[2];
	bool smc;

	if (!run ||
	    !pm_power_off || !of_machine_is_compatible("qcom,pineapple") ||
	    of_property_read_u32_array(of_root, "qcom,msm-id", id, 2) ||
	    id[0] != 557 || id[1] != 131072)
		return;
	np = of_find_compatible_node(NULL, NULL, "arm,psci-1.0");
	smc = np && of_device_is_available(np) &&
	      !of_property_read_string(np, "method", &method) && !strcmp(method, "smc");
	of_node_put(np);
	if (!smc)
		return;
	pr_emerg("VELOX07 early PSCI off run=%s\n", run);
	pm_power_off();
	pr_emerg("VELOX07 early PSCI off returned\n");
}
