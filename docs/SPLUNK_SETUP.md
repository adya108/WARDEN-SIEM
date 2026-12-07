# Splunk Cloud & Windows Sysmon Setup Guide

## 1. Install Microsoft Sysmon on Windows Endpoints
1. Download Sysinternals **Sysmon** and a baseline configuration (e.g., SwiftOnSecurity `sysmonconfig-export.xml`).
2. Install as Administrator:
   ```powershell
   .\Sysmon64.exe -accepteula -i sysmonconfig-export.xml
   ```
3. Verify events appear under **Event Viewer → Applications and Services Logs → Microsoft → Windows → Sysmon → Operational**.

## 2. Configure Splunk Universal Forwarder
1. Install Splunk Universal Forwarder on the Windows endpoint and connect it to your Splunk Cloud receiving credentials package (`splunkclouduf.spl`).
2. Copy `splunk/inputs.conf` and `splunk/props.conf` into:
   `C:\Program Files\SplunkUniversalForwarder\etc\apps\warden_uf_windows\local\`
3. Restart the forwarder service:
   ```powershell
   Restart-Service SplunkForwarder
   ```

## 3. Connect WARDEN Backend to Splunk Cloud
In `backend/.env`:
```env
SPLUNK_HOST=your-stack.splunkcloud.com
SPLUNK_PORT=8089
SPLUNK_TOKEN=your_splunk_bearer_token
SPLUNK_INDEX=windows_security
SPLUNK_HEC_URL=https://http-inputs-your-stack.splunkcloud.com:8088/services/collector/event
SPLUNK_HEC_TOKEN=your_hec_token
SPLUNK_VERIFY_SSL=true
```
Restart the backend. The UI header badge automatically updates from `DEMO / SIMULATED DATA` to `SPLUNK CLOUD LIVE` once verified.
