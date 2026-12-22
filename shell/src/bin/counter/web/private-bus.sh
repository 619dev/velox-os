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
DBUS_SYSTEM_BUS_ADDRESS=$(/usr/bin/dbus-daemon --config-file=/tmp/bus.conf --fork --print-address=1 </dev/null)
case "$DBUS_SESSION_BUS_ADDRESS" in unix:*) ;; *) exit 1 ;; esac
case "$DBUS_SYSTEM_BUS_ADDRESS" in unix:*) ;; *) exit 1 ;; esac
test "$DBUS_SESSION_BUS_ADDRESS" != "$DBUS_SYSTEM_BUS_ADDRESS"
export DBUS_SESSION_BUS_ADDRESS DBUS_SYSTEM_BUS_ADDRESS
