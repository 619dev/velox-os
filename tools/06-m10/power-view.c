// Optional per-browser view. No power source is exported into this sandbox.
#include <gio/gio.h>
#include <stdio.h>

#define SERVICE "org.freedesktop.UPower"
#define DEVICE SERVICE ".Device"
#define PATH "/org/freedesktop/UPower/devices/DisplayDevice"
#define BUS "org.freedesktop.DBus"

static const char xml[] =
    "<node><interface name='" BUS ".Properties'>"
    "<method name='GetAll'><arg type='s' direction='in'/>"
    "<arg type='a{sv}' direction='out'/></method></interface></node>";

static void get_all(GDBusConnection *connection, const gchar *sender,
                    const gchar *path, const gchar *interface, const gchar *method,
                    GVariant *args, GDBusMethodInvocation *call, gpointer data) {
    (void)connection;
    (void)sender;
    (void)data;
    const char *requested;
    g_variant_get(args, "(&s)", &requested);
    if (g_strcmp0(requested, DEVICE) || g_strcmp0(method, "GetAll") ||
        g_strcmp0(interface, BUS ".Properties") || g_strcmp0(path, PATH)) {
        g_dbus_method_invocation_return_dbus_error(
            call, BUS ".Error.UnknownInterface", "Unsupported power interface");
        return;
    }
    GVariantBuilder fields;
    g_variant_builder_init(&fields, G_VARIANT_TYPE_VARDICT);
    g_variant_builder_add(&fields, "{sv}", "IsPresent", g_variant_new_boolean(FALSE));
    g_variant_builder_add(&fields, "{sv}", "Type", g_variant_new_uint32(0));
    g_variant_builder_add(&fields, "{sv}", "State", g_variant_new_uint32(0));
    g_dbus_method_invocation_return_value(call, g_variant_new("(a{sv})", &fields));
    fputs("M610 private DisplayDevice GetAll absent\n", stderr);
}

int main(void) {
    static const GDBusInterfaceVTable handlers = {.method_call = get_all};
    GError *error = NULL;
    const gchar *address = g_getenv("DBUS_SYSTEM_BUS_ADDRESS");
    if (!address || !g_str_has_prefix(address, "unix:")) return 2;
    GDBusConnection *bus = g_dbus_connection_new_for_address_sync(
        address, G_DBUS_CONNECTION_FLAGS_AUTHENTICATION_CLIENT |
                 G_DBUS_CONNECTION_FLAGS_MESSAGE_BUS_CONNECTION,
        NULL, NULL, &error);
    if (!bus) goto fail;
    g_dbus_connection_set_exit_on_close(bus, TRUE);
    GDBusNodeInfo *node = g_dbus_node_info_new_for_xml(xml, &error);
    if (!node || !g_dbus_connection_register_object(
            bus, PATH, node->interfaces[0], &handlers, NULL, NULL, &error)) goto fail;
    GVariant *result = g_dbus_connection_call_sync(
        bus, BUS, "/org/freedesktop/DBus", BUS, "RequestName", g_variant_new("(su)", SERVICE, 4u),
        G_VARIANT_TYPE("(u)"), G_DBUS_CALL_FLAGS_NONE, 3000, NULL, &error);
    if (!result) goto fail;
    guint32 reply;
    g_variant_get(result, "(u)", &reply);
    g_variant_unref(result);
    if (reply != 1) return 3;
    if (!g_file_set_contents("/tmp/power-ready", "1", 1, &error)) goto fail;
    g_main_loop_run(g_main_loop_new(NULL, FALSE));
    return 0;
fail:
    if (error) g_printerr("power-view: %s\n", error->message);
    return 1;
}
