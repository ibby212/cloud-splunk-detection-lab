# splunk01 server-side config (for reference; lives in /opt/splunk/etc/system/local)

- `web.conf`: `server.socket_host = 127.0.0.1` so Splunk Web listens on localhost only. Reached via SSH tunnel.
- `inputs.conf`: `[splunktcp://9997]` to receive forwarder data.
- `indexes.conf`: three indexes, `sysmon`, `wineventlog`, `linux`.
- `props.conf` / `transforms.conf`: extract fields (EventCode, Image, CommandLine, ParentImage, User) from the Sysmon XML sourcetype.
