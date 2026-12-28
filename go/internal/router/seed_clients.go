package router

import "vantage/internal/changes"

const (
	demoGB  = 1024.0 * 1024.0 * 1024.0
	demoDay = int64(86_400_000)
)

func seedClients(now int64) []changes.ClientDevice {
	str := func(s string) *string { return &s }
	num := func(n int) *int { return &n }
	client := func(
		id, name, hostname, ip, mac, vendor, deviceType, connection string,
		ap *string, signal *int, online bool, firstSeenAgo, lastSeenAgo int64,
		upGB, downGB float64, os *string,
	) changes.ClientDevice {
		return changes.ClientDevice{
			ID: id, Name: name, Hostname: hostname, IP: ip, Mac: mac, Vendor: vendor,
			DeviceType: deviceType, Connection: connection, AccessPoint: ap, SignalDbm: signal,
			Online: online, FirstSeen: now - firstSeenAgo, LastSeen: now - lastSeenAgo,
			UploadBytes: upGB * demoGB, DownloadBytes: downGB * demoGB, OS: os,
		}
	}
	return []changes.ClientDevice{
		client("dev-lin-mbp", "林晓的 MacBook Pro", "lin-mbp", "10.10.10.36", "A8:60:B6:1C:4E:21", "Apple", "laptop", "wired",
			nil, nil, true, 38*demoDay, 12_000, 1.84, 18.62, str("macOS 15.2")),
		client("dev-designer", "设计部 iMac", "design-imac", "10.10.10.58", "3C:22:FB:7A:92:04", "Apple", "desktop", "wired",
			nil, nil, true, 91*demoDay, 25_000, 6.4, 74.8, str("macOS 15.2")),
		client("nas-finance", "财务部 NAS", "finance-nas", "10.10.10.20", "24:5E:BE:0A:11:8C", "Synology", "nas", "wired",
			nil, nil, true, 210*demoDay, 5_000, 142.6, 38.2, str("DSM 7.2")),
		client("tv-meeting", "会议室 Apple TV", "meeting-atv", "10.10.10.114", "5C:AA:FD:31:8C:77", "Apple", "tv", "wireless",
			str("Office-AP-02"), num(-54), true, 120*demoDay, 40_000, 0.42, 36.8, str("tvOS 18")),
		client("printer-01", "行政打印机", "printer-01", "10.10.10.31", "00:1B:A9:4C:2D:6F", "Brother", "printer", "wired",
			nil, nil, true, 300*demoDay, 180_000, 0.08, 0.21, nil),
		client("cam-03", "物业摄像头-03", "cam-03", "172.16.30.23", "C4:2F:90:11:A5:3E", "Hikvision", "camera", "wired",
			nil, nil, true, 260*demoDay, 2_000, 4.8, 0.32, str("IP Camera")),
		client("guest-iphone", "访客 iPhone 15", "guest-iphone", "10.20.30.57", "8C:85:90:E2:14:9B", "Apple", "phone", "wireless",
			str("Guest-AP-01"), num(-61), true, 2*3_600_000, 8_000, 0.36, 2.94, str("iOS 18.2")),
		client("iot-gw", "IoT 环境网关", "iot-gateway", "10.20.30.18", "50:02:91:BD:77:10", "Espressif", "iot", "wireless",
			str("Guest-AP-01"), num(-67), true, 180*demoDay, 15_000, 0.12, 0.09, str("ESP-IDF")),
		client("dev-zhou", "周工的 ThinkPad", "zhou-thinkpad", "10.10.10.72", "54:E1:AD:A6:2F:99", "Lenovo", "laptop", "wireless",
			str("Office-AP-03"), num(-49), true, 60*demoDay, 20_000, 2.6, 24.7, str("Windows 11")),
		client("guest-android", "访客 Android", "guest-android", "10.20.30.61", "38:2C:4A:7F:9C:02", "Xiaomi", "phone", "wireless",
			str("Guest-AP-01"), num(-72), true, 45*60_000, 30_000, 0.18, 1.12, str("Android 15")),
		client("lab-01", "研发测试机", "lab-01", "10.10.10.88", "B4:2E:99:AA:32:0F", "Dell", "server", "wired",
			nil, nil, true, 45*demoDay, 4_000, 3.1, 7.6, str("Ubuntu 24.04 LTS")),
		client("tablet-meeting", "会议室 iPad", "meeting-ipad", "10.10.10.126", "F0:18:98:4D:5A:33", "Apple", "tablet", "wireless",
			str("Office-AP-02"), num(-58), true, 15*demoDay, 60_000, 0.22, 3.4, str("iPadOS 18")),
		client("kindle-lobby", "前台 Kindle", "lobby-kindle", "10.20.30.44", "74:C2:46:9A:0B:51", "Amazon", "tablet", "wireless",
			str("Guest-AP-01"), nil, false, 20*demoDay, 6*3_600_000, 0.02, 0.08, nil),
		client("scanner-wh", "仓库扫码终端", "warehouse-scanner", "10.10.10.47", "00:17:C8:3E:5A:91", "Zebra", "other", "wireless",
			str("Office-AP-01"), nil, false, 100*demoDay, 2*demoDay, 0.01, 0.03, nil),
	}
}
