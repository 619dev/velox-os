# Executed only inside the per-browser Bubblewrap namespace.
set -eu
umask 077
cat > /tmp/bus.conf <<'XML'
<busconfig>
  <type>session</type>
  <listen>unix:tmpdir=/tmp</listen>
  <auth>EXTERNAL</auth>
  <policy context="default">
    <allow user="*"/>
    <deny own="*"/>
    <deny send_destination="*"/>
    <allow send_destination="org.freedesktop.DBus"/>
    <allow receive_sender="org.freedesktop.DBus"/>
  </policy>
</busconfig>
XML
# No activation directories, host sockets or guest bus addresses.
DBUS_SESSION_BUS_ADDRESS=$(/usr/bin/dbus-daemon --config-file=/tmp/bus.conf --fork --print-address=1 </dev/null)
system_config=/tmp/bus.conf
if [ "${power_view:-0}" = 1 ]; then
    system_config=/tmp/system.conf
    sed '/<\/policy>/,$d' /tmp/bus.conf > "$system_config"
    cat >> "$system_config" <<'XML'
    <allow own="org.freedesktop.UPower"/>
    <allow send_destination="org.freedesktop.UPower" send_path="/org/freedesktop/UPower/devices/DisplayDevice" send_interface="org.freedesktop.DBus.Properties" send_member="GetAll"/>
    <allow receive_type="method_call" receive_interface="org.freedesktop.DBus.Properties" receive_member="GetAll"/>
    <allow send_requested_reply="true"/>
    <allow receive_requested_reply="true"/>
  </policy>
</busconfig>
XML
fi
DBUS_SYSTEM_BUS_ADDRESS=$(/usr/bin/dbus-daemon --config-file="$system_config" --fork --print-address=1 </dev/null)
case "$DBUS_SESSION_BUS_ADDRESS" in unix:*) ;; *) exit 1 ;; esac
case "$DBUS_SYSTEM_BUS_ADDRESS" in unix:*) ;; *) exit 1 ;; esac
test "$DBUS_SESSION_BUS_ADDRESS" != "$DBUS_SYSTEM_BUS_ADDRESS"
export DBUS_SESSION_BUS_ADDRESS DBUS_SYSTEM_BUS_ADDRESS
if [ "${power_view:-0}" = 1 ]; then
    /usr/lib/velox/power-view </dev/null >/dev/null &
    pid=$!
    i=0
    while [ ! -s /tmp/power-ready ]; do
        kill -0 "$pid"
        i=$((i + 1))
        [ "$i" -lt 200 ] || exit 1
        sleep 0.05
    done
fi
