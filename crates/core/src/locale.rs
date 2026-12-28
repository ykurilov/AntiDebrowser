//! Offline ISO-3166-1 alpha-2 -> Chromium-consistent BCP-47 locale, IANA timezone -> ISO country,
//! mismatch detection, and approximate city coordinates for consistent geolocation.

const FALLBACK_TIMEZONE: &str = "America/New_York";

/// 43 single-subtag `.lproj` packs (sorted) verified 1-to-1 in Patched Chromium 155.
/// Combined with aliases (`nb`, `he`, `id`, `fil`), `es`, and 7 regional packs = 55 packs total.
const SINGLE_SUBTAG_PACKS: &[&str] = &[
    "af", "am", "ar", "bg", "bn", "ca", "cs", "da", "de", "el", "et", "fa", "fi", "fr", "gu", "hi",
    "hr", "hu", "it", "ja", "kn", "ko", "lt", "lv", "ml", "mr", "ms", "nl", "pl", "ro", "ru", "sk",
    "sl", "sr", "sv", "sw", "ta", "te", "th", "tr", "uk", "ur", "vi",
];

const POSIX_LOCALES: &[(&str, &str)] = &[
    ("en-US", "en_US.UTF-8"), ("en-GB", "en_GB.UTF-8"), ("es-419", "es_MX.UTF-8"), ("pt-BR", "pt_BR.UTF-8"),
    ("pt-PT", "pt_PT.UTF-8"), ("zh-CN", "zh_CN.UTF-8"), ("zh-TW", "zh_TW.UTF-8"), ("af", "af_ZA.UTF-8"),
    ("am", "am_ET.UTF-8"), ("ar", "ar_AE.UTF-8"), ("bg", "bg_BG.UTF-8"), ("bn", "bn_BD.UTF-8"),
    ("ca", "ca_ES.UTF-8"), ("cs", "cs_CZ.UTF-8"), ("da", "da_DK.UTF-8"), ("de", "de_DE.UTF-8"),
    ("el", "el_GR.UTF-8"), ("es", "es_ES.UTF-8"), ("et", "et_EE.UTF-8"), ("fa", "fa_IR.UTF-8"),
    ("fi", "fi_FI.UTF-8"), ("fil", "fil_PH.UTF-8"), ("fr", "fr_FR.UTF-8"), ("gu", "gu_IN.UTF-8"),
    ("he", "he_IL.UTF-8"), ("hi", "hi_IN.UTF-8"), ("hr", "hr_HR.UTF-8"), ("hu", "hu_HU.UTF-8"),
    ("id", "id_ID.UTF-8"), ("it", "it_IT.UTF-8"), ("ja", "ja_JP.UTF-8"), ("kn", "kn_IN.UTF-8"),
    ("ko", "ko_KR.UTF-8"), ("lt", "lt_LT.UTF-8"), ("lv", "lv_LV.UTF-8"), ("ml", "ml_IN.UTF-8"),
    ("mr", "mr_IN.UTF-8"), ("ms", "ms_MY.UTF-8"), ("nb", "nb_NO.UTF-8"), ("nl", "nl_NL.UTF-8"),
    ("pl", "pl_PL.UTF-8"), ("ro", "ro_RO.UTF-8"), ("ru", "ru_RU.UTF-8"), ("sk", "sk_SK.UTF-8"),
    ("sl", "sl_SI.UTF-8"), ("sr", "sr_RS.UTF-8"), ("sv", "sv_SE.UTF-8"), ("sw", "sw_TZ.UTF-8"),
    ("ta", "ta_IN.UTF-8"), ("te", "te_IN.UTF-8"), ("th", "th_TH.UTF-8"), ("tr", "tr_TR.UTF-8"),
    ("uk", "uk_UA.UTF-8"), ("ur", "ur_PK.UTF-8"), ("vi", "vi_VN.UTF-8"),
];

const COUNTRY_RAW_LOCALES: &[(&[u8; 2], &str)] = &[
    // North & Central America, Caribbean
    (b"US", "en-US"), (b"CA", "en-CA"), (b"MX", "es-MX"), (b"CR", "es-CR"), (b"PA", "es-PA"),
    (b"GT", "es-GT"), (b"HN", "es-HN"), (b"SV", "es-SV"), (b"NI", "es-NI"), (b"DO", "es-DO"),
    (b"PR", "es-PR"), (b"CU", "es-CU"), (b"JM", "en-JM"), (b"TT", "en-TT"), (b"BS", "en-BS"),
    (b"BB", "en-BB"), (b"BZ", "en-BZ"), (b"HT", "fr-HT"),
    // South America
    (b"BR", "pt-BR"), (b"AR", "es-AR"), (b"CL", "es-CL"), (b"CO", "es-CO"), (b"PE", "es-PE"),
    (b"VE", "es-VE"), (b"EC", "es-EC"), (b"UY", "es-UY"), (b"PY", "es-PY"), (b"BO", "es-BO"),
    (b"GY", "en-GY"), (b"SR", "nl-SR"),
    // Western & Northern Europe
    (b"GB", "en-GB"), (b"IE", "en-IE"), (b"DE", "de-DE"), (b"AT", "de-AT"), (b"CH", "de-CH"),
    (b"LI", "de-LI"), (b"FR", "fr-FR"), (b"MC", "fr-MC"), (b"LU", "fr-LU"), (b"BE", "nl-BE"),
    (b"NL", "nl-NL"), (b"ES", "es-ES"), (b"AD", "ca-AD"), (b"PT", "pt-PT"), (b"IT", "it-IT"),
    (b"SM", "it-SM"), (b"VA", "it-VA"), (b"MT", "mt-MT"), (b"SE", "sv-SE"), (b"NO", "nb-NO"),
    (b"DK", "da-DK"), (b"FI", "fi-FI"), (b"IS", "is-IS"),
    // Central, Southern & Eastern Europe
    (b"PL", "pl-PL"), (b"CZ", "cs-CZ"), (b"SK", "sk-SK"), (b"HU", "hu-HU"), (b"RO", "ro-RO"),
    (b"BG", "bg-BG"), (b"GR", "el-GR"), (b"CY", "el-CY"), (b"HR", "hr-HR"), (b"SI", "sl-SI"),
    (b"RS", "sr-RS"), (b"BA", "bs-BA"), (b"ME", "sr-ME"), (b"MK", "mk-MK"), (b"AL", "sq-AL"),
    (b"EE", "et-EE"), (b"LV", "lv-LV"), (b"LT", "lt-LT"), (b"UA", "uk-UA"), (b"BY", "ru-RU"),
    (b"MD", "ro-MD"), (b"RU", "ru-RU"),
    // Caucasus & Central Asia
    (b"GE", "ka-GE"), (b"AM", "hy-AM"), (b"AZ", "az-AZ"), (b"KZ", "ru-KZ"), (b"UZ", "uz-UZ"),
    (b"KG", "ky-KG"), (b"TJ", "tg-TJ"), (b"TM", "tk-TM"),
    // Middle East
    (b"TR", "tr-TR"), (b"IL", "he-IL"), (b"AE", "ar-AE"), (b"SA", "ar-SA"), (b"QA", "ar-QA"),
    (b"KW", "ar-KW"), (b"BH", "ar-BH"), (b"OM", "ar-OM"), (b"JO", "ar-JO"), (b"LB", "ar-LB"),
    (b"IQ", "ar-IQ"), (b"SY", "ar-SY"), (b"YE", "ar-YE"), (b"PS", "ar-PS"), (b"IR", "fa-IR"),
    // East & Southeast Asia
    (b"JP", "ja-JP"), (b"KR", "ko-KR"), (b"CN", "zh-CN"), (b"HK", "zh-HK"), (b"MO", "zh-MO"),
    (b"TW", "zh-TW"), (b"MN", "mn-MN"), (b"SG", "en-SG"), (b"MY", "ms-MY"), (b"ID", "id-ID"),
    (b"TH", "th-TH"), (b"VN", "vi-VN"), (b"PH", "en-PH"), (b"KH", "km-KH"), (b"LA", "lo-LA"),
    (b"MM", "my-MM"), (b"BN", "ms-BN"), (b"TL", "pt-TL"),
    // South Asia
    (b"IN", "en-IN"), (b"PK", "ur-PK"), (b"BD", "bn-BD"), (b"LK", "si-LK"), (b"NP", "ne-NP"),
    (b"BT", "dz-BT"), (b"MV", "dv-MV"), (b"AF", "fa-AF"),
    // Oceania
    (b"AU", "en-AU"), (b"NZ", "en-NZ"), (b"FJ", "en-FJ"), (b"PG", "en-PG"), (b"GU", "en-GU"),
    (b"WS", "sm-WS"),
    // Africa
    (b"ZA", "en-ZA"), (b"EG", "ar-EG"), (b"MA", "ar-MA"), (b"DZ", "ar-DZ"), (b"TN", "ar-TN"),
    (b"LY", "ar-LY"), (b"NG", "en-NG"), (b"KE", "en-KE"), (b"GH", "en-GH"), (b"TZ", "sw-TZ"),
    (b"UG", "en-UG"), (b"ET", "am-ET"), (b"SN", "fr-SN"), (b"CI", "fr-CI"), (b"CM", "fr-CM"),
    (b"CD", "fr-CD"), (b"AO", "pt-AO"), (b"MZ", "pt-MZ"), (b"ZW", "en-ZW"), (b"ZM", "en-ZM"),
    (b"BW", "en-BW"), (b"NA", "en-NA"), (b"MU", "en-MU"), (b"RW", "rw-RW"), (b"SD", "ar-SD"),
];

const SINGLE_TZ_COUNTRIES: &[(&str, &str)] = &[
    ("America/Bogota", "CO"), ("America/Lima", "PE"), ("America/Caracas", "VE"),
    ("America/Montevideo", "UY"), ("America/Asuncion", "PY"), ("America/La_Paz", "BO"),
    ("America/Costa_Rica", "CR"), ("America/Panama", "PA"), ("America/Guatemala", "GT"),
    ("America/Tegucigalpa", "HN"), ("America/El_Salvador", "SV"), ("America/Managua", "NI"),
    ("America/Santo_Domingo", "DO"), ("America/Puerto_Rico", "PR"),
    ("Europe/Vienna", "AT"), ("Europe/Zurich", "CH"), ("Europe/Vaduz", "LI"),
    ("Europe/Paris", "FR"), ("Europe/Monaco", "MC"), ("Europe/Luxembourg", "LU"),
    ("Europe/Brussels", "BE"), ("Europe/Amsterdam", "NL"), ("Europe/Andorra", "AD"),
    ("Europe/Rome", "IT"), ("Europe/Malta", "MT"), ("Europe/Stockholm", "SE"),
    ("Europe/Oslo", "NO"), ("Europe/Copenhagen", "DK"), ("Europe/Helsinki", "FI"),
    ("Europe/Prague", "CZ"), ("Europe/Bratislava", "SK"), ("Europe/Budapest", "HU"),
    ("Europe/Bucharest", "RO"), ("Europe/Sofia", "BG"), ("Europe/Athens", "GR"),
    ("Europe/Zagreb", "HR"), ("Europe/Ljubljana", "SI"), ("Europe/Belgrade", "RS"),
    ("Europe/Sarajevo", "BA"), ("Europe/Podgorica", "ME"), ("Europe/Skopje", "MK"),
    ("Europe/Tirane", "AL"), ("Europe/Tallinn", "EE"), ("Europe/Riga", "LV"),
    ("Europe/Vilnius", "LT"), ("Europe/Minsk", "BY"),
    ("Asia/Tbilisi", "GE"), ("Asia/Yerevan", "AM"), ("Asia/Baku", "AZ"),
    ("Asia/Bishkek", "KG"), ("Asia/Dushanbe", "TJ"), ("Asia/Dubai", "AE"),
    ("Asia/Riyadh", "SA"), ("Asia/Qatar", "QA"), ("Asia/Kuwait", "KW"),
    ("Asia/Bahrain", "BH"), ("Asia/Muscat", "OM"), ("Asia/Amman", "JO"),
    ("Asia/Beirut", "LB"), ("Asia/Baghdad", "IQ"), ("Asia/Damascus", "SY"),
    ("Asia/Aden", "YE"), ("Asia/Bangkok", "TH"), ("Asia/Manila", "PH"),
    ("Asia/Phnom_Penh", "KH"), ("Asia/Vientiane", "LA"), ("Asia/Brunei", "BN"),
    ("Asia/Dili", "TL"), ("Asia/Karachi", "PK"), ("Asia/Colombo", "LK"),
    ("Indian/Maldives", "MV"), ("Asia/Kabul", "AF"), ("Pacific/Fiji", "FJ"),
    ("Pacific/Port_Moresby", "PG"), ("Pacific/Guam", "GU"),
    ("Africa/Johannesburg", "ZA"), ("Africa/Casablanca", "MA"), ("Africa/Algiers", "DZ"),
    ("Africa/Tunis", "TN"), ("Africa/Lagos", "NG"), ("Africa/Nairobi", "KE"),
    ("Africa/Accra", "GH"), ("Africa/Dar_es_Salaam", "TZ"), ("Africa/Kampala", "UG"),
    ("Africa/Addis_Ababa", "ET"), ("Africa/Dakar", "SN"), ("Africa/Abidjan", "CI"),
    ("Africa/Douala", "CM"), ("Africa/Luanda", "AO"), ("Africa/Maputo", "MZ"),
    ("Africa/Harare", "ZW"), ("Africa/Lusaka", "ZM"), ("Africa/Gaborone", "BW"),
    ("Africa/Windhoek", "NA"), ("Indian/Mauritius", "MU"), ("Africa/Kigali", "RW"),
    ("Africa/Khartoum", "SD"),
];

const TZ_COORDS: &[(&[&str], (f64, f64))] = &[
    // US & Canada
    (&["America/New_York", "US/Eastern"], (40.7128, -74.0060)), (&["America/Chicago", "US/Central"], (41.8781, -87.6298)),
    (&["America/Denver", "US/Mountain"], (39.7392, -104.9903)), (&["America/Los_Angeles", "US/Pacific"], (34.0522, -118.2437)),
    (&["America/Phoenix", "US/Arizona"], (33.4484, -112.0740)), (&["America/Anchorage", "US/Alaska"], (61.2181, -149.9003)),
    (&["Pacific/Honolulu", "US/Hawaii"], (21.3069, -157.8583)), (&["America/Detroit", "US/Michigan"], (42.3314, -83.0458)),
    (&["America/Indiana/Indianapolis", "America/Indianapolis", "US/East-Indiana"], (39.7684, -86.1581)),
    (&["America/Boise"], (43.6150, -116.2023)),
    (&["America/Toronto", "Canada/Eastern", "America/Montreal"], (43.6532, -79.3832)),
    (&["America/Vancouver", "Canada/Pacific"], (49.2827, -123.1207)), (&["America/Edmonton", "Canada/Mountain"], (53.5461, -113.4938)),
    (&["America/Winnipeg", "Canada/Central"], (49.8951, -97.1384)), (&["America/Halifax", "Canada/Atlantic"], (44.6488, -63.5752)),
    (&["America/St_Johns", "Canada/Newfoundland"], (47.5615, -52.7126)),
    // Latin America
    (&["America/Mexico_City", "Mexico/General"], (19.4326, -99.1332)), (&["America/Cancun"], (21.1619, -86.8515)),
    (&["America/Tijuana"], (32.5149, -117.0382)), (&["America/Monterrey"], (25.6866, -100.3161)),
    (&["America/Sao_Paulo", "Brazil/East"], (-23.5505, -46.6333)), (&["America/Manaus", "Brazil/West"], (-3.1190, -60.0217)),
    (&["America/Fortaleza"], (-3.7172, -38.5433)), (&["America/Argentina/Buenos_Aires", "America/Buenos_Aires"], (-34.6037, -58.3816)),
    (&["America/Santiago", "Chile/Continental"], (-33.4489, -70.6693)), (&["America/Bogota"], (4.7110, -74.0721)),
    (&["America/Lima"], (-12.0464, -77.0428)), (&["America/Caracas"], (10.4806, -66.9036)),
    (&["America/Guayaquil"], (-2.1709, -79.9224)), (&["America/Montevideo"], (-34.9011, -56.1645)),
    (&["America/Panama"], (8.9824, -79.5199)), (&["America/Costa_Rica"], (9.9281, -84.0907)),
    // Europe
    (&["Europe/London", "GB", "GB-Eire"], (51.5074, -0.1278)), (&["Europe/Dublin", "Eire"], (53.3498, -6.2603)),
    (&["Europe/Berlin"], (52.5200, 13.4050)), (&["Europe/Vienna"], (48.2082, 16.3738)),
    (&["Europe/Zurich"], (47.3769, 8.5417)), (&["Europe/Paris"], (48.8566, 2.3522)),
    (&["Europe/Brussels"], (50.8503, 4.3517)), (&["Europe/Amsterdam"], (52.3676, 4.9041)),
    (&["Europe/Luxembourg"], (49.6116, 6.1319)), (&["Europe/Madrid"], (40.4168, -3.7038)),
    (&["Atlantic/Canary"], (28.1235, -15.4363)), (&["Europe/Lisbon", "Portugal"], (38.7223, -9.1393)),
    (&["Europe/Rome"], (41.9028, 12.4964)), (&["Europe/Malta"], (35.8989, 14.5146)),
    (&["Europe/Stockholm"], (59.3293, 18.0686)), (&["Europe/Oslo"], (59.9139, 10.7522)),
    (&["Europe/Copenhagen"], (55.6761, 12.5683)), (&["Europe/Helsinki"], (60.1699, 24.9384)),
    (&["Atlantic/Reykjavik", "Iceland"], (64.1466, -21.9426)), (&["Europe/Warsaw", "Poland"], (52.2297, 21.0122)),
    (&["Europe/Prague"], (50.0755, 14.4378)), (&["Europe/Bratislava"], (48.1486, 17.1077)),
    (&["Europe/Budapest"], (47.4979, 19.0402)), (&["Europe/Bucharest"], (44.4268, 26.1025)),
    (&["Europe/Sofia"], (42.6977, 23.3219)), (&["Europe/Athens"], (37.9838, 23.7275)),
    (&["Asia/Nicosia", "Europe/Nicosia"], (35.1856, 33.3823)), (&["Europe/Zagreb"], (45.8150, 15.9819)),
    (&["Europe/Ljubljana"], (46.0569, 14.5058)), (&["Europe/Belgrade"], (44.7866, 20.4489)),
    (&["Europe/Tallinn"], (59.4370, 24.7536)), (&["Europe/Riga"], (56.9496, 24.1052)),
    (&["Europe/Vilnius"], (54.6872, 25.2797)), (&["Europe/Kyiv", "Europe/Kiev"], (50.4501, 30.5234)),
    (&["Europe/Minsk"], (53.9006, 27.5590)), (&["Europe/Chisinau"], (47.0105, 28.8638)),
    (&["Europe/Moscow", "W-SU"], (55.7558, 37.6173)), (&["Europe/Kaliningrad"], (54.7104, 20.4522)),
    (&["Europe/Samara"], (53.1959, 50.1002)), (&["Asia/Yekaterinburg"], (56.8389, 60.6057)),
    (&["Asia/Novosibirsk"], (55.0084, 82.9357)), (&["Asia/Krasnoyarsk"], (56.0153, 92.8932)),
    (&["Asia/Irkutsk"], (52.2870, 104.3050)), (&["Asia/Vladivostok"], (43.1155, 131.8855)),
    // Caucasus, Central Asia & Middle East
    (&["Asia/Tbilisi"], (41.7151, 44.8271)), (&["Asia/Yerevan"], (40.1872, 44.5152)),
    (&["Asia/Baku"], (40.4093, 49.8671)), (&["Asia/Almaty"], (43.2389, 76.8897)),
    (&["Asia/Tashkent"], (41.2995, 69.2401)), (&["Asia/Bishkek"], (42.8746, 74.5698)),
    (&["Europe/Istanbul", "Asia/Istanbul", "Turkey"], (41.0082, 28.9784)),
    (&["Asia/Jerusalem", "Asia/Tel_Aviv", "Israel"], (32.0853, 34.7818)),
    (&["Asia/Dubai"], (25.2048, 55.2708)), (&["Asia/Riyadh"], (24.7136, 46.6753)),
    (&["Asia/Qatar"], (25.2854, 51.5310)), (&["Asia/Kuwait"], (29.3759, 47.9774)),
    (&["Asia/Amman"], (31.9454, 35.9284)), (&["Asia/Tehran", "Iran"], (35.6892, 51.3890)),
    // East, SE, South Asia, Oceania & Africa
    (&["Asia/Tokyo", "Japan"], (35.6762, 139.6503)), (&["Asia/Seoul", "ROK"], (37.5665, 126.9780)),
    (&["Asia/Shanghai", "PRC"], (31.2304, 121.4737)), (&["Asia/Hong_Kong", "Hongkong"], (22.3193, 114.1694)),
    (&["Asia/Taipei", "ROC"], (25.0330, 121.5654)), (&["Asia/Singapore", "Singapore"], (1.3521, 103.8198)),
    (&["Asia/Kuala_Lumpur"], (3.1390, 101.6869)), (&["Asia/Jakarta"], (-6.2088, 106.8456)),
    (&["Asia/Makassar", "Asia/Ujung_Pandang"], (-8.6500, 115.2167)), (&["Asia/Jayapura"], (-2.5916, 140.6690)),
    (&["Asia/Bangkok"], (13.7563, 100.5018)), (&["Asia/Ho_Chi_Minh", "Asia/Saigon"], (10.8231, 106.6297)),
    (&["Asia/Manila"], (14.5995, 120.9842)), (&["Asia/Phnom_Penh"], (11.5564, 104.9282)),
    (&["Asia/Kolkata", "Asia/Calcutta"], (19.0760, 72.8777)), (&["Asia/Karachi"], (24.8607, 67.0011)),
    (&["Asia/Dhaka", "Asia/Dacca"], (23.8103, 90.4125)), (&["Asia/Colombo"], (6.9271, 79.8612)),
    (&["Asia/Kathmandu", "Asia/Katmandu"], (27.7172, 85.3240)),
    (&["Australia/Sydney", "Australia/NSW", "Australia/ACT", "Australia/Canberra"], (-33.8688, 151.2093)),
    (&["Australia/Melbourne", "Australia/Victoria"], (-37.8136, 144.9631)),
    (&["Australia/Brisbane", "Australia/Queensland"], (-27.4698, 153.0251)),
    (&["Australia/Perth", "Australia/West"], (-31.9505, 115.8605)),
    (&["Australia/Adelaide", "Australia/South"], (-34.9285, 138.6007)),
    (&["Pacific/Auckland", "NZ"], (-36.8485, 174.7633)),
    (&["Africa/Johannesburg"], (-26.2041, 28.0473)), (&["Africa/Cairo", "Egypt"], (30.0444, 31.2357)),
    (&["Africa/Casablanca"], (33.5731, -7.5898)), (&["Africa/Lagos"], (6.5244, 3.3792)),
    (&["Africa/Nairobi"], (-1.2921, 36.8219)),
];

pub fn system_timezone() -> String {
    iana_time_zone::get_timezone()
        .ok()
        .map(|tz| tz.trim().to_owned())
        .filter(|tz| !tz.is_empty())
        .unwrap_or_else(|| FALLBACK_TIMEZONE.to_owned())
}

/// Normalizes any BCP-47 locale tag to an exact Chromium 155 `.lproj`/V8/ICU locale tag.
pub fn normalize_chromium_locale_static(locale: &str) -> &'static str {
    let base = locale.trim().split(['.', '@']).next().unwrap_or("").trim();
    let mut parts = base.split(['-', '_']).filter(|s| !s.is_empty());
    let Some(raw_lang) = parts.next() else { return "en-US" };

    let (mut script, mut region) = (None, None);
    for subtag in parts {
        if script.is_none() && subtag.len() == 4 && subtag.bytes().all(|b| b.is_ascii_alphabetic()) {
            script = Some(subtag);
        } else if region.is_none()
            && ((subtag.len() == 2 && subtag.bytes().all(|b| b.is_ascii_alphabetic()))
                || (subtag.len() == 3 && subtag.bytes().all(|b| b.is_ascii_digit())))
        {
            region = Some(subtag);
        }
    }

    let lang = raw_lang.to_ascii_lowercase();
    let region_upper = region.map(str::to_ascii_uppercase);
    let script_lower = script.map(str::to_ascii_lowercase);

    match lang.as_str() {
        "en" => match region_upper.as_deref() {
            None | Some("US" | "PH" | "GU" | "AS" | "MP" | "VI" | "PR" | "UM" | "MH" | "FM" | "PW") => "en-US",
            Some(_) => "en-GB",
        },
        "es" => match region_upper.as_deref() {
            Some("419" | "AR" | "BO" | "BZ" | "CL" | "CO" | "CR" | "CU" | "DO" | "EC" | "GT"
                | "HN" | "MX" | "NI" | "PA" | "PE" | "PR" | "PY" | "SV" | "US" | "UY" | "VE") => "es-419",
            _ => "es",
        },
        "pt" => match region_upper.as_deref() {
            None | Some("BR") => "pt-BR",
            Some(_) => "pt-PT",
        },
        "zh" => if script_lower.as_deref() == Some("hant")
            || matches!(region_upper.as_deref(), Some("TW" | "HK" | "MO"))
        { "zh-TW" } else { "zh-CN" },
        "no" | "nb" => "nb",
        "iw" | "he" => "he",
        "in" | "id" => "id",
        "tl" | "fil" => "fil",
        other => SINGLE_SUBTAG_PACKS.binary_search(&other).map(|i| SINGLE_SUBTAG_PACKS[i]).unwrap_or("en-US"),
    }
}

/// Canonicalizes a BCP-47 locale tag while preserving its regional subtag (e.g. `es_ES.UTF-8` -> `es-ES`,
/// `de-de` -> `de-DE`, `zh-hans-cn` -> `zh-Hans-CN`, empty -> `en-US`).
pub fn canonicalize_bcp47_locale(locale: &str) -> String {
    let base = locale.trim().split(['.', '@']).next().unwrap_or("").trim();
    let mut parts = base.split(['-', '_']).filter(|s| !s.is_empty());
    let Some(raw_lang) = parts.next() else {
        return "en-US".to_owned();
    };
    if !raw_lang.bytes().all(|b| b.is_ascii_alphabetic()) || !(2..=3).contains(&raw_lang.len()) {
        return "en-US".to_owned();
    }
    let lang = match raw_lang.to_ascii_lowercase().as_str() {
        "iw" => "he".to_owned(),
        "in" => "id".to_owned(),
        "tl" => "fil".to_owned(),
        "no" => "nb".to_owned(),
        other => other.to_owned(),
    };

    let (mut script, mut region) = (None, None);
    for subtag in parts {
        if script.is_none() && subtag.len() == 4 && subtag.bytes().all(|b| b.is_ascii_alphabetic()) {
            let mut chars = subtag.chars();
            if let Some(first) = chars.next() {
                let mut s = String::with_capacity(4);
                s.push(first.to_ascii_uppercase());
                s.push_str(&chars.as_str().to_ascii_lowercase());
                script = Some(s);
            }
        } else if region.is_none()
            && ((subtag.len() == 2 && subtag.bytes().all(|b| b.is_ascii_alphabetic()))
                || (subtag.len() == 3 && subtag.bytes().all(|b| b.is_ascii_digit())))
        {
            region = Some(subtag.to_ascii_uppercase());
        }
    }

    let mut out = lang;
    if let Some(s) = script {
        out.push('-');
        out.push_str(&s);
    }
    if let Some(r) = region {
        out.push('-');
        out.push_str(&r);
    }
    out
}

pub fn normalize_chromium_locale(locale: &str) -> String {
    normalize_chromium_locale_static(locale).to_owned()
}

pub fn posix_utf8_locale(locale: &str) -> &'static str {
    let norm = normalize_chromium_locale_static(locale);
    POSIX_LOCALES.iter().find(|(k, _)| *k == norm).map_or("en_US.UTF-8", |(_, v)| *v)
}

pub fn locale_for_country(iso2: &str) -> Option<&'static str> {
    let b = iso2.trim().as_bytes();
    if b.len() != 2 {
        return None;
    }
    let code = [b[0].to_ascii_uppercase(), b[1].to_ascii_uppercase()];
    COUNTRY_RAW_LOCALES
        .iter()
        .find(|(c, _)| **c == code)
        .map(|(_, loc)| *loc)
}

/// Maps an IANA timezone name (including legacy `Link` aliases) to its ISO-3166-1 alpha-2 code.
pub fn country_for_timezone(iana: &str) -> Option<&'static str> {
    let tz = iana.trim();
    let multi = match tz {
        "America/New_York" | "America/Chicago" | "America/Denver" | "America/Los_Angeles"
        | "America/Phoenix" | "America/Anchorage" | "America/Juneau" | "America/Sitka"
        | "America/Metlakatla" | "America/Yakutat" | "America/Nome" | "America/Adak"
        | "America/Detroit" | "America/Boise" | "America/Indiana/Indianapolis"
        | "America/Indiana/Knox" | "America/Indiana/Marengo" | "America/Indiana/Petersburg"
        | "America/Indiana/Tell_City" | "America/Indiana/Vevay" | "America/Indiana/Vincennes"
        | "America/Indiana/Winamac" | "America/Kentucky/Louisville" | "America/Kentucky/Monticello"
        | "America/Menominee" | "America/North_Dakota/Beulah" | "America/North_Dakota/Center"
        | "America/North_Dakota/New_Salem" | "Pacific/Honolulu" | "America/Indianapolis"
        | "America/Fort_Wayne" | "America/Knox_IN" | "America/Louisville" | "US/Eastern"
        | "US/Central" | "US/Mountain" | "US/Pacific" | "US/Alaska" | "US/Aleutian"
        | "US/Arizona" | "US/East-Indiana" | "US/Hawaii" | "US/Indiana-Starke" | "US/Michigan" => "US",
        "America/Toronto" | "America/Vancouver" | "America/Edmonton" | "America/Winnipeg"
        | "America/Halifax" | "America/St_Johns" | "America/Regina" | "America/Moncton"
        | "America/Glace_Bay" | "America/Goose_Bay" | "America/Whitehorse" | "America/Dawson"
        | "America/Yellowknife" | "America/Iqaluit" | "America/Thunder_Bay" | "America/Montreal"
        | "Canada/Eastern" | "Canada/Central" | "Canada/Mountain" | "Canada/Pacific"
        | "Canada/Atlantic" | "Canada/Newfoundland" | "Canada/Saskatchewan" | "Canada/Yukon" => "CA",
        "America/Mexico_City" | "America/Cancun" | "America/Monterrey" | "America/Tijuana"
        | "America/Hermosillo" | "America/Chihuahua" | "America/Mazatlan" | "America/Merida"
        | "Mexico/General" | "Mexico/BajaNorte" | "Mexico/BajaSur" => "MX",
        "America/Sao_Paulo" | "America/Manaus" | "America/Fortaleza" | "America/Recife"
        | "America/Belem" | "America/Bahia" | "America/Cuiaba" | "America/Campo_Grande"
        | "America/Porto_Velho" | "America/Rio_Branco" | "Brazil/East" | "Brazil/West"
        | "Brazil/Acre" | "Brazil/DeNoronha" => "BR",
        "America/Argentina/Buenos_Aires" | "America/Argentina/Cordoba" | "America/Argentina/Mendoza"
        | "America/Argentina/Salta" | "America/Argentina/Rosario" | "America/Buenos_Aires"
        | "America/Cordoba" | "America/Mendoza" => "AR",
        "America/Santiago" | "Pacific/Easter" | "Chile/Continental" | "Chile/EasterIsland" => "CL",
        "America/Guayaquil" | "Pacific/Galapagos" => "EC",
        "America/Havana" | "Cuba" => "CU",
        "America/Jamaica" | "Jamaica" => "JM",
        "Europe/London" | "Europe/Belfast" | "GB" | "GB-Eire" => "GB",
        "Europe/Dublin" | "Eire" => "IE",
        "Europe/Berlin" | "Europe/Busingen" => "DE",
        "Europe/Madrid" | "Atlantic/Canary" | "Africa/Ceuta" => "ES",
        "Europe/Lisbon" | "Atlantic/Madeira" | "Atlantic/Azores" | "Portugal" => "PT",
        "Atlantic/Reykjavik" | "Iceland" => "IS",
        "Europe/Warsaw" | "Poland" => "PL",
        "Asia/Nicosia" | "Europe/Nicosia" | "Asia/Famagusta" => "CY",
        "Europe/Kyiv" | "Europe/Kiev" | "Europe/Uzhgorod" | "Europe/Zaporozhye" => "UA",
        "Europe/Chisinau" | "Europe/Tiraspol" => "MD",
        "Europe/Moscow" | "Europe/Kaliningrad" | "Europe/Samara" | "Europe/Volgograd"
        | "Europe/Saratov" | "Europe/Astrakhan" | "Europe/Ulyanovsk" | "Europe/Kirov"
        | "Asia/Yekaterinburg" | "Asia/Omsk" | "Asia/Novosibirsk" | "Asia/Barnaul"
        | "Asia/Tomsk" | "Asia/Novokuznetsk" | "Asia/Krasnoyarsk" | "Asia/Irkutsk"
        | "Asia/Chita" | "Asia/Yakutsk" | "Asia/Khandyga" | "Asia/Vladivostok"
        | "Asia/Ust-Nera" | "Asia/Magadan" | "Asia/Sakhalin" | "Asia/Srednekolymsk"
        | "Asia/Kamchatka" | "Asia/Anadyr" | "W-SU" => "RU",
        "Asia/Almaty" | "Asia/Qyzylorda" | "Asia/Qostanay" | "Asia/Aqtobe" | "Asia/Aqtau"
        | "Asia/Atyrau" | "Asia/Oral" => "KZ",
        "Asia/Tashkent" | "Asia/Samarkand" => "UZ",
        "Asia/Ashgabat" | "Asia/Ashkhabad" => "TM",
        "Europe/Istanbul" | "Asia/Istanbul" | "Turkey" => "TR",
        "Asia/Jerusalem" | "Asia/Tel_Aviv" | "Israel" => "IL",
        "Asia/Gaza" | "Asia/Hebron" => "PS",
        "Asia/Tehran" | "Iran" => "IR",
        "Asia/Tokyo" | "Japan" => "JP",
        "Asia/Seoul" | "ROK" => "KR",
        "Asia/Shanghai" | "Asia/Urumqi" | "Asia/Chongqing" | "Asia/Chungking" | "Asia/Harbin"
        | "Asia/Kashgar" | "PRC" => "CN",
        "Asia/Hong_Kong" | "Hongkong" => "HK",
        "Asia/Macau" | "Asia/Macao" => "MO",
        "Asia/Taipei" | "ROC" => "TW",
        "Asia/Ulaanbaatar" | "Asia/Ulan_Bator" | "Asia/Hovd" | "Asia/Choibalsan" => "MN",
        "Asia/Singapore" | "Singapore" => "SG",
        "Asia/Kuala_Lumpur" | "Asia/Kuching" => "MY",
        "Asia/Jakarta" | "Asia/Makassar" | "Asia/Jayapura" | "Asia/Pontianak" | "Asia/Ujung_Pandang" => "ID",
        "Asia/Ho_Chi_Minh" | "Asia/Saigon" => "VN",
        "Asia/Yangon" | "Asia/Rangoon" => "MM",
        "Asia/Kolkata" | "Asia/Calcutta" => "IN",
        "Asia/Dhaka" | "Asia/Dacca" => "BD",
        "Asia/Kathmandu" | "Asia/Katmandu" => "NP",
        "Asia/Thimphu" | "Asia/Thimbu" => "BT",
        "Australia/Sydney" | "Australia/Melbourne" | "Australia/Brisbane" | "Australia/Perth"
        | "Australia/Adelaide" | "Australia/Hobart" | "Australia/Darwin" | "Australia/Canberra"
        | "Australia/ACT" | "Australia/NSW" | "Australia/Victoria" | "Australia/Queensland"
        | "Australia/West" | "Australia/South" | "Australia/Tasmania" | "Australia/North"
        | "Australia/Lord_Howe" | "Australia/Broken_Hill" | "Australia/Eucla" | "Australia/Lindeman" => "AU",
        "Pacific/Auckland" | "Pacific/Chatham" | "NZ" | "NZ-CHAT" => "NZ",
        "Africa/Cairo" | "Egypt" => "EG",
        "Africa/Tripoli" | "Libya" => "LY",
        "Africa/Kinshasa" | "Africa/Lubumbashi" => "CD",
        _ => return SINGLE_TZ_COUNTRIES.iter().find(|(k, _)| *k == tz).map(|(_, cc)| *cc),
    };
    Some(multi)
}

pub fn locale_for_timezone(iana: &str) -> Option<&'static str> {
    country_for_timezone(iana).and_then(locale_for_country)
}

pub fn locale_for_country_or_tz(country: Option<&str>, tz: Option<&str>) -> String {
    country
        .and_then(locale_for_country)
        .or_else(|| tz.and_then(locale_for_timezone))
        .unwrap_or("en-US")
        .to_owned()
}

pub fn languages_for_locale(locale: &str) -> Vec<String> {
    let canon = canonicalize_bcp47_locale(locale);
    let primary = canon.split('-').next().unwrap_or("en").to_ascii_lowercase();
    let tag = if canon.eq_ignore_ascii_case("en") {
        "en-US".to_owned()
    } else {
        canon
    };
    let mut out = Vec::with_capacity(4);
    for cand in [tag.as_str(), primary.as_str()] {
        if !cand.is_empty() && !out.iter().any(|e| e == cand) {
            out.push(cand.to_owned());
        }
    }
    if primary != "en" {
        for fb in ["en-US", "en"] {
            if !out.iter().any(|e| e == fb) {
                out.push(fb.to_owned());
            }
        }
    }
    out
}

pub fn locale_timezone_mismatch(locale: &str, timezone: &str) -> Option<String> {
    let tz_country = country_for_timezone(timezone)?;
    let canon = canonicalize_bcp47_locale(locale);
    let norm = normalize_chromium_locale_static(&canon);
    if locale_for_country(tz_country).is_some_and(|exp| {
        exp.eq_ignore_ascii_case(&canon) || normalize_chromium_locale_static(exp) == norm
    }) {
        return None;
    }
    if let Some(locale_country) = extract_locale_region(locale) {
        return (!locale_country.eq_ignore_ascii_case(tz_country)).then(|| {
            format!("Locale '{locale}' (country {locale_country}) does not match timezone '{timezone}' (country {tz_country})")
        });
    }
    let trimmed = locale.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("en") {
        return None;
    }
    let expected = locale_for_country(tz_country)?;
    let same_lang = norm.split('-').next().unwrap_or("").eq_ignore_ascii_case(expected.split('-').next().unwrap_or(""));
    (!same_lang).then(|| format!("Locale '{locale}' does not match timezone '{timezone}' (country {tz_country})"))
}

pub fn approx_coordinates_for_timezone(iana: &str) -> Option<(f64, f64)> {
    let tz = iana.trim();
    TZ_COORDS.iter().find(|(names, _)| names.contains(&tz)).map(|(_, coords)| *coords)
}

fn extract_locale_region(locale: &str) -> Option<String> {
    locale
        .trim()
        .split(['-', '_'])
        .skip(1)
        .find(|s| s.len() == 2 && s.bytes().all(|b| b.is_ascii_alphabetic()))
        .map(str::to_ascii_uppercase)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn country_to_locale_and_chromium_normalization() {
        for (iso2, expected_full, expected_chromium) in [
            ("US", "en-US", "en-US"), ("us", "en-US", "en-US"), ("GB", "en-GB", "en-GB"),
            ("DE", "de-DE", "de"), ("FR", "fr-FR", "fr"), ("RU", "ru-RU", "ru"),
            ("KZ", "ru-KZ", "ru"), ("BY", "ru-RU", "ru"), ("ID", "id-ID", "id"),
            ("SG", "en-SG", "en-GB"), ("JP", "ja-JP", "ja"), ("KR", "ko-KR", "ko"),
            ("NL", "nl-NL", "nl"), ("ES", "es-ES", "es"), ("IT", "it-IT", "it"),
            ("PL", "pl-PL", "pl"), ("UA", "uk-UA", "uk"), ("TR", "tr-TR", "tr"),
            ("AE", "ar-AE", "ar"), ("BR", "pt-BR", "pt-BR"), ("CA", "en-CA", "en-GB"),
            ("AU", "en-AU", "en-GB"), ("IN", "en-IN", "en-GB"), ("TH", "th-TH", "th"),
            ("VN", "vi-VN", "vi"), ("CZ", "cs-CZ", "cs"), ("SE", "sv-SE", "sv"),
            ("NO", "nb-NO", "nb"), ("FI", "fi-FI", "fi"), ("CH", "de-CH", "de"),
            ("AT", "de-AT", "de"), ("IL", "he-IL", "he"), ("MX", "es-MX", "es-419"),
            ("AR", "es-AR", "es-419"), ("HK", "zh-HK", "zh-TW"), ("TW", "zh-TW", "zh-TW"),
            ("CN", "zh-CN", "zh-CN"), ("MY", "ms-MY", "ms"), ("PH", "en-PH", "en-US"),
            ("GE", "ka-GE", "en-US"), ("AM", "hy-AM", "en-US"), ("UZ", "uz-UZ", "en-US"),
            ("CY", "el-CY", "el"), ("GR", "el-GR", "el"), ("PT", "pt-PT", "pt-PT"),
            ("BE", "nl-BE", "nl"), ("DK", "da-DK", "da"), ("IE", "en-IE", "en-GB"),
            ("NZ", "en-NZ", "en-GB"), ("ZA", "en-ZA", "en-GB"), ("JM", "en-JM", "en-GB"),
            ("TT", "en-TT", "en-GB"), ("BS", "en-BS", "en-GB"), ("BB", "en-BB", "en-GB"),
            ("BZ", "en-BZ", "en-GB"), ("GY", "en-GY", "en-GB"), ("ME", "sr-ME", "sr"),
        ] {
            assert_eq!(locale_for_country(iso2), Some(expected_full), "iso2={iso2}");
            assert_eq!(normalize_chromium_locale(expected_full), expected_chromium, "iso2={iso2}");
        }
        assert!(locale_for_country("XX").is_none() && locale_for_country("USA").is_none() && locale_for_country("").is_none());

        for (input, expected) in [
            ("en-US", "en-US"), ("en-GB", "en-GB"), ("es-419", "es-419"), ("pt-BR", "pt-BR"),
            ("pt-PT", "pt-PT"), ("zh-CN", "zh-CN"), ("zh-TW", "zh-TW"), ("en-SG", "en-GB"),
            ("en-IE", "en-GB"), ("en-AU", "en-GB"), ("en-CA", "en-GB"), ("en-NZ", "en-GB"),
            ("en-IN", "en-GB"), ("en-ZA", "en-GB"), ("en-JM", "en-GB"), ("en-TT", "en-GB"),
            ("en-GY", "en-GB"), ("en-BS", "en-GB"), ("en-BB", "en-GB"), ("en-BZ", "en-GB"),
            ("en-NG", "en-GB"), ("en-KE", "en-GB"), ("en-PH", "en-US"), ("en-GU", "en-US"),
            ("en", "en-US"), ("es-MX", "es-419"), ("es-AR", "es-419"), ("es-CO", "es-419"),
            ("es-ES", "es"), ("es", "es"), ("zh-HK", "zh-TW"), ("zh-MO", "zh-TW"),
            ("zh-Hant-TW", "zh-TW"), ("zh-Hans-CN", "zh-CN"), ("pt-AO", "pt-PT"),
            ("pt-MZ", "pt-PT"), ("pt", "pt-BR"), ("de-DE", "de"), ("de-AT", "de"),
            ("de-CH", "de"), ("fr-FR", "fr"), ("fr-CA", "fr"), ("ru-RU", "ru"), ("ru-KZ", "ru"),
            ("ja-JP", "ja"), ("ko-KR", "ko"), ("id-ID", "id"), ("th-TH", "th"), ("vi-VN", "vi"),
            ("tr-TR", "tr"), ("pl-PL", "pl"), ("nl-NL", "nl"), ("it-IT", "it"), ("uk-UA", "uk"),
            ("ar-AE", "ar"), ("he-IL", "he"), ("nb-NO", "nb"), ("no-NO", "nb"), ("sr-ME", "sr"),
            ("ka-GE", "en-US"), ("hy-AM", "en-US"), ("is-IS", "en-US"), ("be-BY", "en-US"),
            ("", "en-US"), ("en_SG.UTF-8", "en-GB"), ("de_DE.UTF-8", "de"),
        ] {
            assert_eq!(normalize_chromium_locale(input), expected, "input={input:?}");
        }

        for (input, expected) in [
            ("en-SG", "en_GB.UTF-8"), ("en-US", "en_US.UTF-8"), ("de", "de_DE.UTF-8"),
            ("de-DE", "de_DE.UTF-8"), ("es-ES", "es_ES.UTF-8"), ("fr-FR", "fr_FR.UTF-8"),
            ("it-IT", "it_IT.UTF-8"), ("nl-NL", "nl_NL.UTF-8"), ("ru", "ru_RU.UTF-8"),
            ("ru-RU", "ru_RU.UTF-8"), ("ja", "ja_JP.UTF-8"), ("ja-JP", "ja_JP.UTF-8"),
            ("es-419", "es_MX.UTF-8"), ("zh-CN", "zh_CN.UTF-8"), ("zh-HK", "zh_TW.UTF-8"),
        ] {
            assert_eq!(posix_utf8_locale(input), expected);
        }
    }

    #[test]
    fn timezone_country_languages_mismatch_and_coordinates() {
        for (tz, cc) in [
            ("Europe/Kiev", "UA"), ("Europe/Kyiv", "UA"), ("Asia/Calcutta", "IN"),
            ("Asia/Kolkata", "IN"), ("US/Eastern", "US"), ("US/Central", "US"),
            ("US/Mountain", "US"), ("US/Pacific", "US"), ("Asia/Saigon", "VN"),
            ("Asia/Ho_Chi_Minh", "VN"), ("Asia/Makassar", "ID"), ("Asia/Jakarta", "ID"),
            ("Europe/Moscow", "RU"), ("America/New_York", "US"), ("America/Los_Angeles", "US"),
            ("Europe/Berlin", "DE"), ("Europe/London", "GB"), ("Asia/Singapore", "SG"),
            ("Asia/Tokyo", "JP"), ("Asia/Dubai", "AE"),
        ] {
            assert_eq!(country_for_timezone(tz), Some(cc));
        }
        assert_eq!(country_for_timezone("Etc/UTC"), None);

        assert_eq!(locale_for_country_or_tz(Some("DE"), Some("America/New_York")), "de-DE");
        assert_eq!(locale_for_country_or_tz(Some("ES"), Some("Europe/Madrid")), "es-ES");
        assert_eq!(locale_for_country_or_tz(None, Some("Asia/Makassar")), "id-ID");
        assert_eq!(locale_for_country_or_tz(Some("SG"), Some("Asia/Singapore")), "en-SG");
        assert_eq!(locale_for_country_or_tz(Some("ZZ"), Some("Europe/Kiev")), "uk-UA");
        assert_eq!(locale_for_country_or_tz(None, None), "en-US");
        assert_eq!(locale_for_country_or_tz(None, Some("Etc/UTC")), "en-US");

        assert_eq!(languages_for_locale("es-ES"), vec!["es-ES", "es", "en-US", "en"]);
        assert_eq!(languages_for_locale("de-DE"), vec!["de-DE", "de", "en-US", "en"]);
        assert_eq!(languages_for_locale("ru-RU"), vec!["ru-RU", "ru", "en-US", "en"]);
        assert_eq!(languages_for_locale("ru"), vec!["ru", "en-US", "en"]);
        assert_eq!(languages_for_locale("en-US"), vec!["en-US", "en"]);
        assert_eq!(languages_for_locale("en-GB"), vec!["en-GB", "en"]);
        assert_eq!(languages_for_locale("en-SG"), vec!["en-SG", "en"]);
        assert_eq!(languages_for_locale("es-MX"), vec!["es-MX", "es", "en-US", "en"]);
        assert_eq!(languages_for_locale("zh-Hans-CN"), vec!["zh-Hans-CN", "zh", "en-US", "en"]);
        assert_eq!(languages_for_locale(""), vec!["en-US", "en"]);

        for (loc, tz) in [
            ("en-US", "America/New_York"), ("en-GB", "Asia/Singapore"), ("en-GB", "Australia/Sydney"),
            ("es-419", "America/Mexico_City"), ("ru-RU", "Europe/Moscow"), ("ru", "Europe/Moscow"),
            ("de", "Europe/Berlin"), ("de-DE", "Europe/Berlin"), ("id-ID", "Asia/Makassar"),
            ("zh-Hans-CN", "Asia/Shanghai"), ("en", "Europe/Berlin"), ("en-US", "Etc/UTC"),
        ] {
            assert!(locale_timezone_mismatch(loc, tz).is_none(), "loc={loc} tz={tz}");
        }
        let warn = locale_timezone_mismatch("ru-RU", "America/New_York").unwrap();
        assert!(warn.contains("RU") && warn.contains("US") && warn.contains("America/New_York"));
        let warn_bare = locale_timezone_mismatch("ru", "America/New_York").unwrap();
        assert!(warn_bare.contains("US") && warn_bare.contains("America/New_York"));

        let tz = system_timezone();
        assert!(!tz.is_empty() && tz == tz.trim());

        for tz in [
            "America/New_York", "US/Pacific", "Europe/London", "Europe/Berlin", "Europe/Moscow",
            "Asia/Singapore", "Asia/Makassar", "Asia/Tokyo", "Asia/Dubai", "Europe/Kiev",
        ] {
            let (lat, lon) = approx_coordinates_for_timezone(tz).unwrap();
            assert!((-90.0..=90.0).contains(&lat) && (-180.0..=180.0).contains(&lon));
        }
    }
}
