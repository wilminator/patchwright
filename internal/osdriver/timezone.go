package osdriver

import (
	"context"
	"strings"
	"time"

	"github.com/wilminator/patchwright/internal/transport"
)

// DetectTimezone returns the server's IANA time zone name ("Europe/Berlin"),
// or "" when it cannot be determined. It is best effort: a scan never fails
// because of it.
func DetectTimezone(ctx context.Context, t transport.Transport, family string) string {
	if family == "windows" {
		res, err := t.Run(ctx, transport.Command{Shell: transport.PowerShell, Script: "[TimeZoneInfo]::Local.Id"})
		if err != nil {
			return ""
		}
		return WindowsToIANA(strings.TrimSpace(string(res.Stdout)))
	}
	res, err := linuxRun(ctx, t, linuxTimezoneScript, false, 0, 1)
	if err != nil {
		return ""
	}
	return cleanZone(string(res.Stdout))
}

// Each source is tried until one gives a name: timedatectl succeeds and
// prints nothing when /etc/localtime is a plain file (Amazon Linux 2023),
// where only the clock's abbreviation says the zone is UTC.
const linuxTimezoneScript = `z=$(timedatectl show -p Timezone --value 2>/dev/null)
[ -n "$z" ] || z=$(cat /etc/timezone 2>/dev/null)
[ -n "$z" ] || z=$(readlink /etc/localtime | sed 's|.*/zoneinfo/||')
[ -n "$z" ] || { [ "$(date +%Z)" = UTC ] && z=UTC; }
echo "$z"`

// cleanZone keeps the first line of s if it is a zone Go knows.
func cleanZone(s string) string {
	s = strings.TrimSpace(strings.SplitN(strings.TrimSpace(s), "\n", 2)[0])
	if s == "" {
		return ""
	}
	if _, err := time.LoadLocation(s); err != nil {
		return ""
	}
	return s
}

// WindowsToIANA maps a Windows time zone id (tzutil /g, TimeZoneInfo.Id) to
// an IANA name. Unknown ids give "". The list follows CLDR's primary zone
// for each Windows id.
func WindowsToIANA(id string) string {
	if z, ok := windowsZones[id]; ok {
		return z
	}
	return cleanZone(id) // already IANA (newer Windows with ICU can report it)
}

var windowsZones = map[string]string{
	"UTC": "UTC", "Dateline Standard Time": "Etc/GMT+12", "UTC-11": "Etc/GMT+11",
	"Hawaiian Standard Time": "Pacific/Honolulu", "Alaskan Standard Time": "America/Anchorage",
	"Pacific Standard Time": "America/Los_Angeles", "Pacific Standard Time (Mexico)": "America/Tijuana",
	"US Mountain Standard Time": "America/Phoenix", "Mountain Standard Time": "America/Denver",
	"Mountain Standard Time (Mexico)": "America/Chihuahua", "Central Standard Time": "America/Chicago",
	"Central Standard Time (Mexico)": "America/Mexico_City", "Canada Central Standard Time": "America/Regina",
	"Eastern Standard Time": "America/New_York", "US Eastern Standard Time": "America/Indianapolis",
	"SA Pacific Standard Time": "America/Bogota", "Atlantic Standard Time": "America/Halifax",
	"Newfoundland Standard Time": "America/St_Johns", "E. South America Standard Time": "America/Sao_Paulo",
	"Argentina Standard Time": "America/Buenos_Aires", "Greenland Standard Time": "America/Godthab",
	"Azores Standard Time": "Atlantic/Azores", "GMT Standard Time": "Europe/London",
	"Greenwich Standard Time": "Atlantic/Reykjavik", "W. Europe Standard Time": "Europe/Berlin",
	"Central Europe Standard Time": "Europe/Budapest", "Central European Standard Time": "Europe/Warsaw",
	"Romance Standard Time": "Europe/Paris", "W. Central Africa Standard Time": "Africa/Lagos",
	"GTB Standard Time": "Europe/Bucharest", "E. Europe Standard Time": "Europe/Chisinau",
	"FLE Standard Time": "Europe/Kiev", "Egypt Standard Time": "Africa/Cairo", "South Africa Standard Time": "Africa/Johannesburg",
	"Israel Standard Time": "Asia/Jerusalem", "Turkey Standard Time": "Europe/Istanbul",
	"Arab Standard Time": "Asia/Riyadh", "Arabic Standard Time": "Asia/Baghdad", "Russian Standard Time": "Europe/Moscow",
	"E. Africa Standard Time": "Africa/Nairobi", "Iran Standard Time": "Asia/Tehran", "Arabian Standard Time": "Asia/Dubai",
	"Pakistan Standard Time": "Asia/Karachi", "India Standard Time": "Asia/Calcutta", "Sri Lanka Standard Time": "Asia/Colombo",
	"Nepal Standard Time": "Asia/Katmandu", "Central Asia Standard Time": "Asia/Almaty", "Bangladesh Standard Time": "Asia/Dhaka",
	"Myanmar Standard Time": "Asia/Rangoon", "SE Asia Standard Time": "Asia/Bangkok", "China Standard Time": "Asia/Shanghai",
	"Singapore Standard Time": "Asia/Singapore", "W. Australia Standard Time": "Australia/Perth", "Taipei Standard Time": "Asia/Taipei",
	"Tokyo Standard Time": "Asia/Tokyo", "Korea Standard Time": "Asia/Seoul", "Cen. Australia Standard Time": "Australia/Adelaide",
	"AUS Central Standard Time": "Australia/Darwin", "E. Australia Standard Time": "Australia/Brisbane",
	"AUS Eastern Standard Time": "Australia/Sydney", "Tasmania Standard Time": "Australia/Hobart",
	"West Pacific Standard Time": "Pacific/Port_Moresby", "New Zealand Standard Time": "Pacific/Auckland",
	"Fiji Standard Time": "Pacific/Fiji", "Tonga Standard Time": "Pacific/Tongatapu", "Samoa Standard Time": "Pacific/Apia",
	// Americas
	"Aleutian Standard Time": "America/Adak", "Marquesas Standard Time": "Pacific/Marquesas",
	"UTC-09": "Etc/GMT+9", "UTC-08": "Etc/GMT+8", "UTC-02": "Etc/GMT+2", "Mid-Atlantic Standard Time": "Etc/GMT+2",
	"Yukon Standard Time": "America/Whitehorse", "Central America Standard Time": "America/Guatemala",
	"Easter Island Standard Time": "Pacific/Easter", "Eastern Standard Time (Mexico)": "America/Cancun",
	"Haiti Standard Time": "America/Port-au-Prince", "Cuba Standard Time": "America/Havana",
	"Turks And Caicos Standard Time": "America/Grand_Turk", "Venezuela Standard Time": "America/Caracas",
	"Central Brazilian Standard Time": "America/Cuiaba", "SA Western Standard Time": "America/La_Paz",
	"Pacific SA Standard Time": "America/Santiago", "Tocantins Standard Time": "America/Araguaina",
	"Paraguay Standard Time": "America/Asuncion", "SA Eastern Standard Time": "America/Cayenne",
	"Montevideo Standard Time": "America/Montevideo", "Magallanes Standard Time": "America/Punta_Arenas",
	"Saint Pierre Standard Time": "America/Miquelon", "Bahia Standard Time": "America/Bahia",
	// Europe, Africa, Middle East
	"Cape Verde Standard Time": "Atlantic/Cape_Verde", "Sao Tome Standard Time": "Africa/Sao_Tome",
	"Morocco Standard Time": "Africa/Casablanca", "Middle East Standard Time": "Asia/Beirut",
	"West Bank Standard Time": "Asia/Hebron", "South Sudan Standard Time": "Africa/Juba",
	"Kaliningrad Standard Time": "Europe/Kaliningrad", "Sudan Standard Time": "Africa/Khartoum",
	"Libya Standard Time": "Africa/Tripoli", "Namibia Standard Time": "Africa/Windhoek",
	"Jordan Standard Time": "Asia/Amman", "Syria Standard Time": "Asia/Damascus",
	"Belarus Standard Time": "Europe/Minsk", "Volgograd Standard Time": "Europe/Volgograd",
	"Astrakhan Standard Time": "Europe/Astrakhan", "Azerbaijan Standard Time": "Asia/Baku",
	"Russia Time Zone 3": "Europe/Samara", "Mauritius Standard Time": "Indian/Mauritius",
	"Saratov Standard Time": "Europe/Saratov", "Georgian Standard Time": "Asia/Tbilisi",
	"Caucasus Standard Time": "Asia/Yerevan",
	// Asia, Pacific
	"Afghanistan Standard Time": "Asia/Kabul", "West Asia Standard Time": "Asia/Tashkent",
	"Qyzylorda Standard Time": "Asia/Qyzylorda", "Ekaterinburg Standard Time": "Asia/Yekaterinburg",
	"Omsk Standard Time": "Asia/Omsk", "Altai Standard Time": "Asia/Barnaul",
	"W. Mongolia Standard Time": "Asia/Hovd", "North Asia Standard Time": "Asia/Krasnoyarsk",
	"N. Central Asia Standard Time": "Asia/Novosibirsk", "Tomsk Standard Time": "Asia/Tomsk",
	"North Asia East Standard Time": "Asia/Irkutsk", "Ulaanbaatar Standard Time": "Asia/Ulaanbaatar",
	"Aus Central W. Standard Time": "Australia/Eucla", "Transbaikal Standard Time": "Asia/Chita",
	"North Korea Standard Time": "Asia/Pyongyang", "Yakutsk Standard Time": "Asia/Yakutsk",
	"Vladivostok Standard Time": "Asia/Vladivostok", "Lord Howe Standard Time": "Australia/Lord_Howe",
	"Bougainville Standard Time": "Pacific/Bougainville", "Russia Time Zone 10": "Asia/Srednekolymsk",
	"Magadan Standard Time": "Asia/Magadan", "Norfolk Standard Time": "Pacific/Norfolk",
	"Sakhalin Standard Time": "Asia/Sakhalin", "Central Pacific Standard Time": "Pacific/Guadalcanal",
	"Russia Time Zone 11": "Asia/Kamchatka", "Kamchatka Standard Time": "Asia/Kamchatka",
	"UTC+12": "Etc/GMT-12", "UTC+13": "Etc/GMT-13", "Chatham Islands Standard Time": "Pacific/Chatham",
	"Line Islands Standard Time": "Pacific/Kiritimati",
}
