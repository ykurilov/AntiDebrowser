//! Offline ISO-3166-1 alpha-2 -> Chromium-consistent BCP-47 locale, IANA timezone -> ISO country,
//! mismatch detection, and approximate city coordinates for consistent geolocation.

const FALLBACK_TIMEZONE: &str = "America/New_York";

/// Returns the host system's IANA timezone name (e.g. `"Asia/Makassar"`, `"Europe/Berlin"`),
/// falling back to `"America/New_York"` if detection fails or returns an empty value.
pub fn system_timezone() -> String {
    iana_time_zone::get_timezone()
        .ok()
        .map(|tz| tz.trim().to_owned())
        .filter(|tz| !tz.is_empty())
        .unwrap_or_else(|| FALLBACK_TIMEZONE.to_owned())
}

/// Normalizes any BCP-47 locale tag to an exact Chromium `.lproj`/V8/ICU locale tag that preserves
/// a 1-to-1 match across `navigator.language`, `navigator.languages[0]`, `Accept-Language`,
/// `Intl.DateTimeFormat().resolvedOptions().locale`, and `WorkerGlobalScope` inside Patched
/// Chromium (avoiding CreepJS Worker `bold-fail` and BrowserScan `Intl` mismatches).
///
/// Empirically verified on Patched Chromium 155 (55 supported `.lproj` packs):
/// - 7 regional packs preserved with region: `en-US`, `en-GB`, `es-419`, `pt-BR`, `pt-PT`, `zh-CN`, `zh-TW`.
/// - 48 single-subtag packs where V8/ICU strips the region: `de`, `fr`, `es`, `ru`, `ja`, `ko`, `id`,
///   `th`, `vi`, `tr`, `pl`, `nl`, `it`, `uk`, `ar`, `he`, `fa`, etc.
/// - Unsupported languages fall back to `en-US` (matching V8/ICU's own fallback).
pub fn normalize_chromium_locale_static(locale: &str) -> &'static str {
    let trimmed = locale.trim();
    if trimmed.is_empty() {
        return "en-US";
    }
    // Strip optional POSIX encoding suffix such as `.UTF-8` or `@euro`.
    let base = trimmed
        .split(['.', '@'])
        .next()
        .unwrap_or("")
        .trim();
    if base.is_empty() {
        return "en-US";
    }

    let mut parts = base.split(['-', '_']).filter(|s| !s.is_empty());
    let Some(raw_lang) = parts.next() else {
        return "en-US";
    };

    let mut script: Option<&str> = None;
    let mut region: Option<&str> = None;
    for subtag in parts {
        if subtag.len() == 4 && subtag.bytes().all(|b| b.is_ascii_alphabetic()) {
            if script.is_none() {
                script = Some(subtag);
            }
        } else if (subtag.len() == 2 && subtag.bytes().all(|b| b.is_ascii_alphabetic()))
            || (subtag.len() == 3 && subtag.bytes().all(|b| b.is_ascii_digit()))
        {
            if region.is_none() {
                region = Some(subtag);
            }
        }
    }

    let lang = raw_lang.to_ascii_lowercase();
    let region_upper = region.map(str::to_ascii_uppercase);
    let script_lower = script.map(str::to_ascii_lowercase);

    match lang.as_str() {
        "en" => match region_upper.as_deref() {
            // US and US-aligned territories resolve to en-US in Chromium ICU.
            None
            | Some("US" | "PH" | "GU" | "AS" | "MP" | "VI" | "PR" | "UM" | "MH" | "FM" | "PW") => {
                "en-US"
            }
            // All other English regional tags (GB, SG, IE, AU, CA, NZ, IN, ZA, Caribbean, Africa, Oceania)
            // resolve to en-GB inside Chromium V8/ICU.
            Some(_) => "en-GB",
        },
        "es" => match region_upper.as_deref() {
            Some(
                "419" | "AR" | "BO" | "BZ" | "CL" | "CO" | "CR" | "CU" | "DO" | "EC" | "GT" | "HN"
                | "MX" | "NI" | "PA" | "PE" | "PR" | "PY" | "SV" | "US" | "UY" | "VE",
            ) => "es-419",
            _ => "es",
        },
        "pt" => match region_upper.as_deref() {
            None | Some("BR") => "pt-BR",
            Some(_) => "pt-PT",
        },
        "zh" => {
            if script_lower.as_deref() == Some("hant")
                || matches!(region_upper.as_deref(), Some("TW" | "HK" | "MO"))
            {
                "zh-TW"
            } else {
                "zh-CN"
            }
        }
        // Legacy BCP-47 primary subtag aliases
        "no" | "nb" => "nb",
        "iw" | "he" => "he",
        "in" | "id" => "id",
        "tl" | "fil" => "fil",
        // All 48 Chromium single-subtag `.lproj` packs verified 1-to-1 in main thread + Worker
        "af" => "af",
        "am" => "am",
        "ar" => "ar",
        "bg" => "bg",
        "bn" => "bn",
        "ca" => "ca",
        "cs" => "cs",
        "da" => "da",
        "de" => "de",
        "el" => "el",
        "et" => "et",
        "fa" => "fa",
        "fi" => "fi",
        "fr" => "fr",
        "gu" => "gu",
        "hi" => "hi",
        "hr" => "hr",
        "hu" => "hu",
        "it" => "it",
        "ja" => "ja",
        "kn" => "kn",
        "ko" => "ko",
        "lt" => "lt",
        "lv" => "lv",
        "ml" => "ml",
        "mr" => "mr",
        "ms" => "ms",
        "nl" => "nl",
        "pl" => "pl",
        "ro" => "ro",
        "ru" => "ru",
        "sk" => "sk",
        "sl" => "sl",
        "sr" => "sr",
        "sv" => "sv",
        "sw" => "sw",
        "ta" => "ta",
        "te" => "te",
        "th" => "th",
        "tr" => "tr",
        "uk" => "uk",
        "ur" => "ur",
        "vi" => "vi",
        _ => "en-US",
    }
}

/// Owned wrapper around [`normalize_chromium_locale_static`].
pub fn normalize_chromium_locale(locale: &str) -> String {
    normalize_chromium_locale_static(locale).to_owned()
}

/// Maps any BCP-47 locale (including Chromium base tags like `"de"` or `"es-419"`) to a valid
/// POSIX UTF-8 locale string suitable for `LANG` and `LC_ALL`.
pub fn posix_utf8_locale(locale: &str) -> &'static str {
    match normalize_chromium_locale_static(locale) {
        "en-US" => "en_US.UTF-8",
        "en-GB" => "en_GB.UTF-8",
        "es-419" => "es_MX.UTF-8",
        "pt-BR" => "pt_BR.UTF-8",
        "pt-PT" => "pt_PT.UTF-8",
        "zh-CN" => "zh_CN.UTF-8",
        "zh-TW" => "zh_TW.UTF-8",
        "af" => "af_ZA.UTF-8",
        "am" => "am_ET.UTF-8",
        "ar" => "ar_AE.UTF-8",
        "bg" => "bg_BG.UTF-8",
        "bn" => "bn_BD.UTF-8",
        "ca" => "ca_ES.UTF-8",
        "cs" => "cs_CZ.UTF-8",
        "da" => "da_DK.UTF-8",
        "de" => "de_DE.UTF-8",
        "el" => "el_GR.UTF-8",
        "es" => "es_ES.UTF-8",
        "et" => "et_EE.UTF-8",
        "fa" => "fa_IR.UTF-8",
        "fi" => "fi_FI.UTF-8",
        "fil" => "fil_PH.UTF-8",
        "fr" => "fr_FR.UTF-8",
        "gu" => "gu_IN.UTF-8",
        "he" => "he_IL.UTF-8",
        "hi" => "hi_IN.UTF-8",
        "hr" => "hr_HR.UTF-8",
        "hu" => "hu_HU.UTF-8",
        "id" => "id_ID.UTF-8",
        "it" => "it_IT.UTF-8",
        "ja" => "ja_JP.UTF-8",
        "kn" => "kn_IN.UTF-8",
        "ko" => "ko_KR.UTF-8",
        "lt" => "lt_LT.UTF-8",
        "lv" => "lv_LV.UTF-8",
        "ml" => "ml_IN.UTF-8",
        "mr" => "mr_IN.UTF-8",
        "ms" => "ms_MY.UTF-8",
        "nb" => "nb_NO.UTF-8",
        "nl" => "nl_NL.UTF-8",
        "pl" => "pl_PL.UTF-8",
        "ro" => "ro_RO.UTF-8",
        "ru" => "ru_RU.UTF-8",
        "sk" => "sk_SK.UTF-8",
        "sl" => "sl_SI.UTF-8",
        "sr" => "sr_RS.UTF-8",
        "sv" => "sv_SE.UTF-8",
        "sw" => "sw_TZ.UTF-8",
        "ta" => "ta_IN.UTF-8",
        "te" => "te_IN.UTF-8",
        "th" => "th_TH.UTF-8",
        "tr" => "tr_TR.UTF-8",
        "uk" => "uk_UA.UTF-8",
        "ur" => "ur_PK.UTF-8",
        "vi" => "vi_VN.UTF-8",
        _ => "en_US.UTF-8",
    }
}

/// Maps an ISO-3166-1 alpha-2 country code (case-insensitive) to its Chromium-consistent BCP-47 locale.
/// Zero heap allocations on lookup; every returned tag is guaranteed to match `normalize_chromium_locale`.
pub fn locale_for_country(iso2: &str) -> Option<&'static str> {
    raw_locale_for_country(iso2).map(normalize_chromium_locale_static)
}

fn raw_locale_for_country(iso2: &str) -> Option<&'static str> {
    let bytes = iso2.trim().as_bytes();
    if bytes.len() != 2 {
        return None;
    }
    let code = [bytes[0].to_ascii_uppercase(), bytes[1].to_ascii_uppercase()];
    match &code {
        // North & Central America, Caribbean
        b"US" => Some("en-US"),
        b"CA" => Some("en-CA"),
        b"MX" => Some("es-MX"),
        b"CR" => Some("es-CR"),
        b"PA" => Some("es-PA"),
        b"GT" => Some("es-GT"),
        b"HN" => Some("es-HN"),
        b"SV" => Some("es-SV"),
        b"NI" => Some("es-NI"),
        b"DO" => Some("es-DO"),
        b"PR" => Some("es-PR"),
        b"CU" => Some("es-CU"),
        b"JM" => Some("en-JM"),
        b"TT" => Some("en-TT"),
        b"BS" => Some("en-BS"),
        b"BB" => Some("en-BB"),
        b"BZ" => Some("en-BZ"),
        b"HT" => Some("fr-HT"),
        // South America
        b"BR" => Some("pt-BR"),
        b"AR" => Some("es-AR"),
        b"CL" => Some("es-CL"),
        b"CO" => Some("es-CO"),
        b"PE" => Some("es-PE"),
        b"VE" => Some("es-VE"),
        b"EC" => Some("es-EC"),
        b"UY" => Some("es-UY"),
        b"PY" => Some("es-PY"),
        b"BO" => Some("es-BO"),
        b"GY" => Some("en-GY"),
        b"SR" => Some("nl-SR"),
        // Western & Northern Europe
        b"GB" => Some("en-GB"),
        b"IE" => Some("en-IE"),
        b"DE" => Some("de-DE"),
        b"AT" => Some("de-AT"),
        b"CH" => Some("de-CH"),
        b"LI" => Some("de-LI"),
        b"FR" => Some("fr-FR"),
        b"MC" => Some("fr-MC"),
        b"LU" => Some("fr-LU"),
        b"BE" => Some("nl-BE"),
        b"NL" => Some("nl-NL"),
        b"ES" => Some("es-ES"),
        b"AD" => Some("ca-AD"),
        b"PT" => Some("pt-PT"),
        b"IT" => Some("it-IT"),
        b"SM" => Some("it-SM"),
        b"VA" => Some("it-VA"),
        b"MT" => Some("mt-MT"),
        b"SE" => Some("sv-SE"),
        b"NO" => Some("nb-NO"),
        b"DK" => Some("da-DK"),
        b"FI" => Some("fi-FI"),
        b"IS" => Some("is-IS"),
        // Central, Southern & Eastern Europe
        b"PL" => Some("pl-PL"),
        b"CZ" => Some("cs-CZ"),
        b"SK" => Some("sk-SK"),
        b"HU" => Some("hu-HU"),
        b"RO" => Some("ro-RO"),
        b"BG" => Some("bg-BG"),
        b"GR" => Some("el-GR"),
        b"CY" => Some("el-CY"),
        b"HR" => Some("hr-HR"),
        b"SI" => Some("sl-SI"),
        b"RS" => Some("sr-RS"),
        b"BA" => Some("bs-BA"),
        b"ME" => Some("sr-ME"),
        b"MK" => Some("mk-MK"),
        b"AL" => Some("sq-AL"),
        b"EE" => Some("et-EE"),
        b"LV" => Some("lv-LV"),
        b"LT" => Some("lt-LT"),
        b"UA" => Some("uk-UA"),
        // Belarus uses Russian widely and Chromium does not ship a `be` locale pack.
        b"BY" => Some("ru-RU"),
        b"MD" => Some("ro-MD"),
        b"RU" => Some("ru-RU"),
        // Caucasus & Central Asia
        b"GE" => Some("ka-GE"),
        b"AM" => Some("hy-AM"),
        b"AZ" => Some("az-AZ"),
        b"KZ" => Some("ru-KZ"),
        b"UZ" => Some("uz-UZ"),
        b"KG" => Some("ky-KG"),
        b"TJ" => Some("tg-TJ"),
        b"TM" => Some("tk-TM"),
        // Middle East
        b"TR" => Some("tr-TR"),
        b"IL" => Some("he-IL"),
        b"AE" => Some("ar-AE"),
        b"SA" => Some("ar-SA"),
        b"QA" => Some("ar-QA"),
        b"KW" => Some("ar-KW"),
        b"BH" => Some("ar-BH"),
        b"OM" => Some("ar-OM"),
        b"JO" => Some("ar-JO"),
        b"LB" => Some("ar-LB"),
        b"IQ" => Some("ar-IQ"),
        b"SY" => Some("ar-SY"),
        b"YE" => Some("ar-YE"),
        b"PS" => Some("ar-PS"),
        b"IR" => Some("fa-IR"),
        // East & Southeast Asia
        b"JP" => Some("ja-JP"),
        b"KR" => Some("ko-KR"),
        b"CN" => Some("zh-CN"),
        b"HK" => Some("zh-HK"),
        b"MO" => Some("zh-MO"),
        b"TW" => Some("zh-TW"),
        b"MN" => Some("mn-MN"),
        b"SG" => Some("en-SG"),
        b"MY" => Some("ms-MY"),
        b"ID" => Some("id-ID"),
        b"TH" => Some("th-TH"),
        b"VN" => Some("vi-VN"),
        b"PH" => Some("en-PH"),
        b"KH" => Some("km-KH"),
        b"LA" => Some("lo-LA"),
        b"MM" => Some("my-MM"),
        b"BN" => Some("ms-BN"),
        b"TL" => Some("pt-TL"),
        // South Asia
        b"IN" => Some("en-IN"),
        b"PK" => Some("ur-PK"),
        b"BD" => Some("bn-BD"),
        b"LK" => Some("si-LK"),
        b"NP" => Some("ne-NP"),
        b"BT" => Some("dz-BT"),
        b"MV" => Some("dv-MV"),
        b"AF" => Some("fa-AF"),
        // Oceania
        b"AU" => Some("en-AU"),
        b"NZ" => Some("en-NZ"),
        b"FJ" => Some("en-FJ"),
        b"PG" => Some("en-PG"),
        b"GU" => Some("en-GU"),
        b"WS" => Some("sm-WS"),
        // Africa
        b"ZA" => Some("en-ZA"),
        b"EG" => Some("ar-EG"),
        b"MA" => Some("ar-MA"),
        b"DZ" => Some("ar-DZ"),
        b"TN" => Some("ar-TN"),
        b"LY" => Some("ar-LY"),
        b"NG" => Some("en-NG"),
        b"KE" => Some("en-KE"),
        b"GH" => Some("en-GH"),
        b"TZ" => Some("sw-TZ"),
        b"UG" => Some("en-UG"),
        b"ET" => Some("am-ET"),
        b"SN" => Some("fr-SN"),
        b"CI" => Some("fr-CI"),
        b"CM" => Some("fr-CM"),
        b"CD" => Some("fr-CD"),
        b"AO" => Some("pt-AO"),
        b"MZ" => Some("pt-MZ"),
        b"ZW" => Some("en-ZW"),
        b"ZM" => Some("en-ZM"),
        b"BW" => Some("en-BW"),
        b"NA" => Some("en-NA"),
        b"MU" => Some("en-MU"),
        b"RW" => Some("rw-RW"),
        b"SD" => Some("ar-SD"),
        _ => None,
    }
}

/// Maps an IANA timezone name (including common legacy tzdata `Link` aliases)
/// to its ISO-3166-1 alpha-2 country code. Zero heap allocations on lookup.
pub fn country_for_timezone(iana: &str) -> Option<&'static str> {
    match iana.trim() {
        // United States (+ legacy US/* aliases)
        "America/New_York"
        | "America/Chicago"
        | "America/Denver"
        | "America/Los_Angeles"
        | "America/Phoenix"
        | "America/Anchorage"
        | "America/Juneau"
        | "America/Sitka"
        | "America/Metlakatla"
        | "America/Yakutat"
        | "America/Nome"
        | "America/Adak"
        | "America/Detroit"
        | "America/Boise"
        | "America/Indiana/Indianapolis"
        | "America/Indiana/Knox"
        | "America/Indiana/Marengo"
        | "America/Indiana/Petersburg"
        | "America/Indiana/Tell_City"
        | "America/Indiana/Vevay"
        | "America/Indiana/Vincennes"
        | "America/Indiana/Winamac"
        | "America/Kentucky/Louisville"
        | "America/Kentucky/Monticello"
        | "America/Menominee"
        | "America/North_Dakota/Beulah"
        | "America/North_Dakota/Center"
        | "America/North_Dakota/New_Salem"
        | "Pacific/Honolulu"
        | "America/Indianapolis"
        | "America/Fort_Wayne"
        | "America/Knox_IN"
        | "America/Louisville"
        | "US/Eastern"
        | "US/Central"
        | "US/Mountain"
        | "US/Pacific"
        | "US/Alaska"
        | "US/Aleutian"
        | "US/Arizona"
        | "US/East-Indiana"
        | "US/Hawaii"
        | "US/Indiana-Starke"
        | "US/Michigan" => Some("US"),
        // Canada (+ legacy Canada/* aliases)
        "America/Toronto"
        | "America/Vancouver"
        | "America/Edmonton"
        | "America/Winnipeg"
        | "America/Halifax"
        | "America/St_Johns"
        | "America/Regina"
        | "America/Moncton"
        | "America/Glace_Bay"
        | "America/Goose_Bay"
        | "America/Whitehorse"
        | "America/Dawson"
        | "America/Yellowknife"
        | "America/Iqaluit"
        | "America/Thunder_Bay"
        | "America/Montreal"
        | "Canada/Eastern"
        | "Canada/Central"
        | "Canada/Mountain"
        | "Canada/Pacific"
        | "Canada/Atlantic"
        | "Canada/Newfoundland"
        | "Canada/Saskatchewan"
        | "Canada/Yukon" => Some("CA"),
        // Latin America & Caribbean
        "America/Mexico_City"
        | "America/Cancun"
        | "America/Monterrey"
        | "America/Tijuana"
        | "America/Hermosillo"
        | "America/Chihuahua"
        | "America/Mazatlan"
        | "America/Merida"
        | "Mexico/General"
        | "Mexico/BajaNorte"
        | "Mexico/BajaSur" => Some("MX"),
        "America/Sao_Paulo"
        | "America/Manaus"
        | "America/Fortaleza"
        | "America/Recife"
        | "America/Belem"
        | "America/Bahia"
        | "America/Cuiaba"
        | "America/Campo_Grande"
        | "America/Porto_Velho"
        | "America/Rio_Branco"
        | "Brazil/East"
        | "Brazil/West"
        | "Brazil/Acre"
        | "Brazil/DeNoronha" => Some("BR"),
        "America/Argentina/Buenos_Aires"
        | "America/Argentina/Cordoba"
        | "America/Argentina/Mendoza"
        | "America/Argentina/Salta"
        | "America/Argentina/Rosario"
        | "America/Buenos_Aires"
        | "America/Cordoba"
        | "America/Mendoza" => Some("AR"),
        "America/Santiago" | "Pacific/Easter" | "Chile/Continental" | "Chile/EasterIsland" => {
            Some("CL")
        }
        "America/Bogota" => Some("CO"),
        "America/Lima" => Some("PE"),
        "America/Caracas" => Some("VE"),
        "America/Guayaquil" | "Pacific/Galapagos" => Some("EC"),
        "America/Montevideo" => Some("UY"),
        "America/Asuncion" => Some("PY"),
        "America/La_Paz" => Some("BO"),
        "America/Costa_Rica" => Some("CR"),
        "America/Panama" => Some("PA"),
        "America/Guatemala" => Some("GT"),
        "America/Tegucigalpa" => Some("HN"),
        "America/El_Salvador" => Some("SV"),
        "America/Managua" => Some("NI"),
        "America/Santo_Domingo" => Some("DO"),
        "America/Puerto_Rico" => Some("PR"),
        "America/Havana" | "Cuba" => Some("CU"),
        "America/Jamaica" | "Jamaica" => Some("JM"),
        // Europe
        "Europe/London" | "Europe/Belfast" | "GB" | "GB-Eire" => Some("GB"),
        "Europe/Dublin" | "Eire" => Some("IE"),
        "Europe/Berlin" | "Europe/Busingen" => Some("DE"),
        "Europe/Vienna" => Some("AT"),
        "Europe/Zurich" => Some("CH"),
        "Europe/Vaduz" => Some("LI"),
        "Europe/Paris" => Some("FR"),
        "Europe/Monaco" => Some("MC"),
        "Europe/Luxembourg" => Some("LU"),
        "Europe/Brussels" => Some("BE"),
        "Europe/Amsterdam" => Some("NL"),
        "Europe/Madrid" | "Atlantic/Canary" | "Africa/Ceuta" => Some("ES"),
        "Europe/Andorra" => Some("AD"),
        "Europe/Lisbon" | "Atlantic/Madeira" | "Atlantic/Azores" | "Portugal" => Some("PT"),
        "Europe/Rome" => Some("IT"),
        "Europe/Malta" => Some("MT"),
        "Europe/Stockholm" => Some("SE"),
        "Europe/Oslo" => Some("NO"),
        "Europe/Copenhagen" => Some("DK"),
        "Europe/Helsinki" => Some("FI"),
        "Atlantic/Reykjavik" | "Iceland" => Some("IS"),
        "Europe/Warsaw" | "Poland" => Some("PL"),
        "Europe/Prague" => Some("CZ"),
        "Europe/Bratislava" => Some("SK"),
        "Europe/Budapest" => Some("HU"),
        "Europe/Bucharest" => Some("RO"),
        "Europe/Sofia" => Some("BG"),
        "Europe/Athens" => Some("GR"),
        "Asia/Nicosia" | "Europe/Nicosia" | "Asia/Famagusta" => Some("CY"),
        "Europe/Zagreb" => Some("HR"),
        "Europe/Ljubljana" => Some("SI"),
        "Europe/Belgrade" => Some("RS"),
        "Europe/Sarajevo" => Some("BA"),
        "Europe/Podgorica" => Some("ME"),
        "Europe/Skopje" => Some("MK"),
        "Europe/Tirane" => Some("AL"),
        "Europe/Tallinn" => Some("EE"),
        "Europe/Riga" => Some("LV"),
        "Europe/Vilnius" => Some("LT"),
        "Europe/Kyiv" | "Europe/Kiev" | "Europe/Uzhgorod" | "Europe/Zaporozhye" => Some("UA"),
        "Europe/Minsk" => Some("BY"),
        "Europe/Chisinau" | "Europe/Tiraspol" => Some("MD"),
        "Europe/Moscow"
        | "Europe/Kaliningrad"
        | "Europe/Samara"
        | "Europe/Volgograd"
        | "Europe/Saratov"
        | "Europe/Astrakhan"
        | "Europe/Ulyanovsk"
        | "Europe/Kirov"
        | "Asia/Yekaterinburg"
        | "Asia/Omsk"
        | "Asia/Novosibirsk"
        | "Asia/Barnaul"
        | "Asia/Tomsk"
        | "Asia/Novokuznetsk"
        | "Asia/Krasnoyarsk"
        | "Asia/Irkutsk"
        | "Asia/Chita"
        | "Asia/Yakutsk"
        | "Asia/Khandyga"
        | "Asia/Vladivostok"
        | "Asia/Ust-Nera"
        | "Asia/Magadan"
        | "Asia/Sakhalin"
        | "Asia/Srednekolymsk"
        | "Asia/Kamchatka"
        | "Asia/Anadyr"
        | "W-SU" => Some("RU"),
        // Caucasus & Central Asia
        "Asia/Tbilisi" => Some("GE"),
        "Asia/Yerevan" => Some("AM"),
        "Asia/Baku" => Some("AZ"),
        "Asia/Almaty"
        | "Asia/Qyzylorda"
        | "Asia/Qostanay"
        | "Asia/Aqtobe"
        | "Asia/Aqtau"
        | "Asia/Atyrau"
        | "Asia/Oral" => Some("KZ"),
        "Asia/Tashkent" | "Asia/Samarkand" => Some("UZ"),
        "Asia/Bishkek" => Some("KG"),
        "Asia/Dushanbe" => Some("TJ"),
        "Asia/Ashgabat" | "Asia/Ashkhabad" => Some("TM"),
        // Middle East
        "Europe/Istanbul" | "Asia/Istanbul" | "Turkey" => Some("TR"),
        "Asia/Jerusalem" | "Asia/Tel_Aviv" | "Israel" => Some("IL"),
        "Asia/Dubai" => Some("AE"),
        "Asia/Riyadh" => Some("SA"),
        "Asia/Qatar" => Some("QA"),
        "Asia/Kuwait" => Some("KW"),
        "Asia/Bahrain" => Some("BH"),
        "Asia/Muscat" => Some("OM"),
        "Asia/Amman" => Some("JO"),
        "Asia/Beirut" => Some("LB"),
        "Asia/Baghdad" => Some("IQ"),
        "Asia/Damascus" => Some("SY"),
        "Asia/Aden" => Some("YE"),
        "Asia/Gaza" | "Asia/Hebron" => Some("PS"),
        "Asia/Tehran" | "Iran" => Some("IR"),
        // East & Southeast Asia
        "Asia/Tokyo" | "Japan" => Some("JP"),
        "Asia/Seoul" | "ROK" => Some("KR"),
        "Asia/Shanghai"
        | "Asia/Urumqi"
        | "Asia/Chongqing"
        | "Asia/Chungking"
        | "Asia/Harbin"
        | "Asia/Kashgar"
        | "PRC" => Some("CN"),
        "Asia/Hong_Kong" | "Hongkong" => Some("HK"),
        "Asia/Macau" | "Asia/Macao" => Some("MO"),
        "Asia/Taipei" | "ROC" => Some("TW"),
        "Asia/Ulaanbaatar" | "Asia/Ulan_Bator" | "Asia/Hovd" | "Asia/Choibalsan" => Some("MN"),
        "Asia/Singapore" | "Singapore" => Some("SG"),
        "Asia/Kuala_Lumpur" | "Asia/Kuching" => Some("MY"),
        "Asia/Jakarta"
        | "Asia/Makassar"
        | "Asia/Jayapura"
        | "Asia/Pontianak"
        | "Asia/Ujung_Pandang" => Some("ID"),
        "Asia/Bangkok" => Some("TH"),
        "Asia/Ho_Chi_Minh" | "Asia/Saigon" => Some("VN"),
        "Asia/Manila" => Some("PH"),
        "Asia/Phnom_Penh" => Some("KH"),
        "Asia/Vientiane" => Some("LA"),
        "Asia/Yangon" | "Asia/Rangoon" => Some("MM"),
        "Asia/Brunei" => Some("BN"),
        "Asia/Dili" => Some("TL"),
        // South Asia
        "Asia/Kolkata" | "Asia/Calcutta" => Some("IN"),
        "Asia/Karachi" => Some("PK"),
        "Asia/Dhaka" | "Asia/Dacca" => Some("BD"),
        "Asia/Colombo" => Some("LK"),
        "Asia/Kathmandu" | "Asia/Katmandu" => Some("NP"),
        "Asia/Thimphu" | "Asia/Thimbu" => Some("BT"),
        "Indian/Maldives" => Some("MV"),
        "Asia/Kabul" => Some("AF"),
        // Oceania
        "Australia/Sydney"
        | "Australia/Melbourne"
        | "Australia/Brisbane"
        | "Australia/Perth"
        | "Australia/Adelaide"
        | "Australia/Hobart"
        | "Australia/Darwin"
        | "Australia/Canberra"
        | "Australia/ACT"
        | "Australia/NSW"
        | "Australia/Victoria"
        | "Australia/Queensland"
        | "Australia/West"
        | "Australia/South"
        | "Australia/Tasmania"
        | "Australia/North"
        | "Australia/Lord_Howe"
        | "Australia/Broken_Hill"
        | "Australia/Eucla"
        | "Australia/Lindeman" => Some("AU"),
        "Pacific/Auckland" | "Pacific/Chatham" | "NZ" | "NZ-CHAT" => Some("NZ"),
        "Pacific/Fiji" => Some("FJ"),
        "Pacific/Port_Moresby" => Some("PG"),
        "Pacific/Guam" => Some("GU"),
        // Africa
        "Africa/Johannesburg" => Some("ZA"),
        "Africa/Cairo" | "Egypt" => Some("EG"),
        "Africa/Casablanca" => Some("MA"),
        "Africa/Algiers" => Some("DZ"),
        "Africa/Tunis" => Some("TN"),
        "Africa/Tripoli" | "Libya" => Some("LY"),
        "Africa/Lagos" => Some("NG"),
        "Africa/Nairobi" => Some("KE"),
        "Africa/Accra" => Some("GH"),
        "Africa/Dar_es_Salaam" => Some("TZ"),
        "Africa/Kampala" => Some("UG"),
        "Africa/Addis_Ababa" => Some("ET"),
        "Africa/Dakar" => Some("SN"),
        "Africa/Abidjan" => Some("CI"),
        "Africa/Douala" => Some("CM"),
        "Africa/Kinshasa" | "Africa/Lubumbashi" => Some("CD"),
        "Africa/Luanda" => Some("AO"),
        "Africa/Maputo" => Some("MZ"),
        "Africa/Harare" => Some("ZW"),
        "Africa/Lusaka" => Some("ZM"),
        "Africa/Gaborone" => Some("BW"),
        "Africa/Windhoek" => Some("NA"),
        "Indian/Mauritius" => Some("MU"),
        "Africa/Kigali" => Some("RW"),
        "Africa/Khartoum" => Some("SD"),
        _ => None,
    }
}

/// Resolves a BCP-47 locale from an IANA timezone name. Zero heap allocations.
pub fn locale_for_timezone(iana: &str) -> Option<&'static str> {
    country_for_timezone(iana).and_then(locale_for_country)
}

/// Resolves the best BCP-47 locale from an optional ISO-2 country code and/or IANA timezone,
/// falling back to `"en-US"`.
pub fn locale_for_country_or_tz(country: Option<&str>, tz: Option<&str>) -> String {
    country
        .and_then(locale_for_country)
        .or_else(|| tz.and_then(locale_for_timezone))
        .unwrap_or("en-US")
        .to_owned()
}

/// Builds a realistic, Chromium-consistent `navigator.languages` / `Accept-Language` list
/// for a BCP-47 locale (normalized first through [`normalize_chromium_locale_static`]).
///
/// Examples:
/// - `"ru-RU"` / `"ru"` -> `["ru", "en-US", "en"]`
/// - `"en-US"` -> `["en-US", "en"]`
/// - `"en-GB"` / `"en-SG"` -> `["en-GB", "en"]`
/// - `"es-MX"` / `"es-419"` -> `["es-419", "es", "en-US", "en"]`
/// - `"pt-BR"` -> `["pt-BR", "pt", "en-US", "en"]`
pub fn languages_for_locale(locale: &str) -> Vec<String> {
    let normalized = normalize_chromium_locale_static(locale);
    let primary = normalized
        .split('-')
        .next()
        .unwrap_or("en")
        .to_ascii_lowercase();

    let mut out = Vec::with_capacity(4);
    push_unique(&mut out, normalized.to_owned());
    if !primary.is_empty() {
        push_unique(&mut out, primary.clone());
    }
    if primary != "en" {
        push_unique(&mut out, "en-US".to_owned());
        push_unique(&mut out, "en".to_owned());
    }
    out
}

/// Returns a human-readable warning if `locale` does not match the country of `timezone`
/// (e.g. `ru-RU` or `ru` with `America/New_York`).
/// Returns `None` when the normalized locale matches the timezone's country locale (e.g.
/// `en-GB` with `Asia/Singapore`, `es-419` with `America/Mexico_City`, `de` with `Europe/Berlin`),
/// or when either side lacks a known country.
pub fn locale_timezone_mismatch(locale: &str, timezone: &str) -> Option<String> {
    let tz_country = country_for_timezone(timezone)?;
    let normalized_locale = normalize_chromium_locale_static(locale);
    if locale_for_country(tz_country) == Some(normalized_locale) {
        return None;
    }

    if let Some(locale_country) = extract_locale_region(locale) {
        if locale_country.eq_ignore_ascii_case(tz_country) {
            return None;
        }
        return Some(format!(
            "Locale '{locale}' (country {locale_country}) does not match timezone '{timezone}' (country {tz_country})"
        ));
    }

    // Bare language tags (e.g. "ru", "de", "ja"): generic "en" is allowed anywhere,
    // otherwise compare against the timezone country's expected primary language.
    let trimmed = locale.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("en") {
        return None;
    }
    let expected_for_tz = locale_for_country(tz_country)?;
    let locale_primary = normalized_locale.split('-').next().unwrap_or("");
    let expected_primary = expected_for_tz.split('-').next().unwrap_or("");
    if locale_primary.eq_ignore_ascii_case(expected_primary) {
        None
    } else {
        Some(format!(
            "Locale '{locale}' does not match timezone '{timezone}' (country {tz_country})"
        ))
    }
}

/// Returns approximate `(latitude, longitude)` of a major city for the given IANA timezone
/// (including common legacy aliases) so profiles without manual coordinates can expose
/// consistent geolocation. Zero heap allocations.
pub fn approx_coordinates_for_timezone(iana: &str) -> Option<(f64, f64)> {
    match iana.trim() {
        // US
        "America/New_York" | "US/Eastern" => Some((40.7128, -74.0060)),
        "America/Chicago" | "US/Central" => Some((41.8781, -87.6298)),
        "America/Denver" | "US/Mountain" => Some((39.7392, -104.9903)),
        "America/Los_Angeles" | "US/Pacific" => Some((34.0522, -118.2437)),
        "America/Phoenix" | "US/Arizona" => Some((33.4484, -112.0740)),
        "America/Anchorage" | "US/Alaska" => Some((61.2181, -149.9003)),
        "Pacific/Honolulu" | "US/Hawaii" => Some((21.3069, -157.8583)),
        "America/Detroit" | "US/Michigan" => Some((42.3314, -83.0458)),
        "America/Indiana/Indianapolis" | "America/Indianapolis" | "US/East-Indiana" => {
            Some((39.7684, -86.1581))
        }
        "America/Boise" => Some((43.6150, -116.2023)),
        // Canada
        "America/Toronto" | "Canada/Eastern" | "America/Montreal" => Some((43.6532, -79.3832)),
        "America/Vancouver" | "Canada/Pacific" => Some((49.2827, -123.1207)),
        "America/Edmonton" | "Canada/Mountain" => Some((53.5461, -113.4938)),
        "America/Winnipeg" | "Canada/Central" => Some((49.8951, -97.1384)),
        "America/Halifax" | "Canada/Atlantic" => Some((44.6488, -63.5752)),
        "America/St_Johns" | "Canada/Newfoundland" => Some((47.5615, -52.7126)),
        // Latin America
        "America/Mexico_City" | "Mexico/General" => Some((19.4326, -99.1332)),
        "America/Cancun" => Some((21.1619, -86.8515)),
        "America/Tijuana" => Some((32.5149, -117.0382)),
        "America/Monterrey" => Some((25.6866, -100.3161)),
        "America/Sao_Paulo" | "Brazil/East" => Some((-23.5505, -46.6333)),
        "America/Manaus" | "Brazil/West" => Some((-3.1190, -60.0217)),
        "America/Fortaleza" => Some((-3.7172, -38.5433)),
        "America/Argentina/Buenos_Aires" | "America/Buenos_Aires" => Some((-34.6037, -58.3816)),
        "America/Santiago" | "Chile/Continental" => Some((-33.4489, -70.6693)),
        "America/Bogota" => Some((4.7110, -74.0721)),
        "America/Lima" => Some((-12.0464, -77.0428)),
        "America/Caracas" => Some((10.4806, -66.9036)),
        "America/Guayaquil" => Some((-2.1709, -79.9224)),
        "America/Montevideo" => Some((-34.9011, -56.1645)),
        "America/Panama" => Some((8.9824, -79.5199)),
        "America/Costa_Rica" => Some((9.9281, -84.0907)),
        // Europe
        "Europe/London" | "GB" | "GB-Eire" => Some((51.5074, -0.1278)),
        "Europe/Dublin" | "Eire" => Some((53.3498, -6.2603)),
        "Europe/Berlin" => Some((52.5200, 13.4050)),
        "Europe/Vienna" => Some((48.2082, 16.3738)),
        "Europe/Zurich" => Some((47.3769, 8.5417)),
        "Europe/Paris" => Some((48.8566, 2.3522)),
        "Europe/Brussels" => Some((50.8503, 4.3517)),
        "Europe/Amsterdam" => Some((52.3676, 4.9041)),
        "Europe/Luxembourg" => Some((49.6116, 6.1319)),
        "Europe/Madrid" => Some((40.4168, -3.7038)),
        "Atlantic/Canary" => Some((28.1235, -15.4363)),
        "Europe/Lisbon" | "Portugal" => Some((38.7223, -9.1393)),
        "Europe/Rome" => Some((41.9028, 12.4964)),
        "Europe/Malta" => Some((35.8989, 14.5146)),
        "Europe/Stockholm" => Some((59.3293, 18.0686)),
        "Europe/Oslo" => Some((59.9139, 10.7522)),
        "Europe/Copenhagen" => Some((55.6761, 12.5683)),
        "Europe/Helsinki" => Some((60.1699, 24.9384)),
        "Atlantic/Reykjavik" | "Iceland" => Some((64.1466, -21.9426)),
        "Europe/Warsaw" | "Poland" => Some((52.2297, 21.0122)),
        "Europe/Prague" => Some((50.0755, 14.4378)),
        "Europe/Bratislava" => Some((48.1486, 17.1077)),
        "Europe/Budapest" => Some((47.4979, 19.0402)),
        "Europe/Bucharest" => Some((44.4268, 26.1025)),
        "Europe/Sofia" => Some((42.6977, 23.3219)),
        "Europe/Athens" => Some((37.9838, 23.7275)),
        "Asia/Nicosia" | "Europe/Nicosia" => Some((35.1856, 33.3823)),
        "Europe/Zagreb" => Some((45.8150, 15.9819)),
        "Europe/Ljubljana" => Some((46.0569, 14.5058)),
        "Europe/Belgrade" => Some((44.7866, 20.4489)),
        "Europe/Tallinn" => Some((59.4370, 24.7536)),
        "Europe/Riga" => Some((56.9496, 24.1052)),
        "Europe/Vilnius" => Some((54.6872, 25.2797)),
        "Europe/Kyiv" | "Europe/Kiev" => Some((50.4501, 30.5234)),
        "Europe/Minsk" => Some((53.9006, 27.5590)),
        "Europe/Chisinau" => Some((47.0105, 28.8638)),
        "Europe/Moscow" | "W-SU" => Some((55.7558, 37.6173)),
        "Europe/Kaliningrad" => Some((54.7104, 20.4522)),
        "Europe/Samara" => Some((53.1959, 50.1002)),
        "Asia/Yekaterinburg" => Some((56.8389, 60.6057)),
        "Asia/Novosibirsk" => Some((55.0084, 82.9357)),
        "Asia/Krasnoyarsk" => Some((56.0153, 92.8932)),
        "Asia/Irkutsk" => Some((52.2870, 104.3050)),
        "Asia/Vladivostok" => Some((43.1155, 131.8855)),
        // Caucasus & Central Asia
        "Asia/Tbilisi" => Some((41.7151, 44.8271)),
        "Asia/Yerevan" => Some((40.1872, 44.5152)),
        "Asia/Baku" => Some((40.4093, 49.8671)),
        "Asia/Almaty" => Some((43.2389, 76.8897)),
        "Asia/Tashkent" => Some((41.2995, 69.2401)),
        "Asia/Bishkek" => Some((42.8746, 74.5698)),
        // Middle East
        "Europe/Istanbul" | "Asia/Istanbul" | "Turkey" => Some((41.0082, 28.9784)),
        "Asia/Jerusalem" | "Asia/Tel_Aviv" | "Israel" => Some((32.0853, 34.7818)),
        "Asia/Dubai" => Some((25.2048, 55.2708)),
        "Asia/Riyadh" => Some((24.7136, 46.6753)),
        "Asia/Qatar" => Some((25.2854, 51.5310)),
        "Asia/Kuwait" => Some((29.3759, 47.9774)),
        "Asia/Amman" => Some((31.9454, 35.9284)),
        "Asia/Tehran" | "Iran" => Some((35.6892, 51.3890)),
        // East & Southeast Asia
        "Asia/Tokyo" | "Japan" => Some((35.6762, 139.6503)),
        "Asia/Seoul" | "ROK" => Some((37.5665, 126.9780)),
        "Asia/Shanghai" | "PRC" => Some((31.2304, 121.4737)),
        "Asia/Hong_Kong" | "Hongkong" => Some((22.3193, 114.1694)),
        "Asia/Taipei" | "ROC" => Some((25.0330, 121.5654)),
        "Asia/Singapore" | "Singapore" => Some((1.3521, 103.8198)),
        "Asia/Kuala_Lumpur" => Some((3.1390, 101.6869)),
        "Asia/Jakarta" => Some((-6.2088, 106.8456)),
        "Asia/Makassar" | "Asia/Ujung_Pandang" => Some((-8.6500, 115.2167)),
        "Asia/Jayapura" => Some((-2.5916, 140.6690)),
        "Asia/Bangkok" => Some((13.7563, 100.5018)),
        "Asia/Ho_Chi_Minh" | "Asia/Saigon" => Some((10.8231, 106.6297)),
        "Asia/Manila" => Some((14.5995, 120.9842)),
        "Asia/Phnom_Penh" => Some((11.5564, 104.9282)),
        // South Asia
        "Asia/Kolkata" | "Asia/Calcutta" => Some((19.0760, 72.8777)),
        "Asia/Karachi" => Some((24.8607, 67.0011)),
        "Asia/Dhaka" | "Asia/Dacca" => Some((23.8103, 90.4125)),
        "Asia/Colombo" => Some((6.9271, 79.8612)),
        "Asia/Kathmandu" | "Asia/Katmandu" => Some((27.7172, 85.3240)),
        // Oceania
        "Australia/Sydney" | "Australia/NSW" | "Australia/ACT" | "Australia/Canberra" => {
            Some((-33.8688, 151.2093))
        }
        "Australia/Melbourne" | "Australia/Victoria" => Some((-37.8136, 144.9631)),
        "Australia/Brisbane" | "Australia/Queensland" => Some((-27.4698, 153.0251)),
        "Australia/Perth" | "Australia/West" => Some((-31.9505, 115.8605)),
        "Australia/Adelaide" | "Australia/South" => Some((-34.9285, 138.6007)),
        "Pacific/Auckland" | "NZ" => Some((-36.8485, 174.7633)),
        // Africa
        "Africa/Johannesburg" => Some((-26.2041, 28.0473)),
        "Africa/Cairo" | "Egypt" => Some((30.0444, 31.2357)),
        "Africa/Casablanca" => Some((33.5731, -7.5898)),
        "Africa/Lagos" => Some((6.5244, 3.3792)),
        "Africa/Nairobi" => Some((-1.2921, 36.8219)),
        _ => None,
    }
}

fn push_unique(list: &mut Vec<String>, value: String) {
    if !list.iter().any(|existing| existing == &value) {
        list.push(value);
    }
}

fn extract_locale_region(locale: &str) -> Option<String> {
    let mut parts = locale.trim().split(['-', '_']);
    let _lang = parts.next()?;
    for subtag in parts {
        if subtag.len() == 2 && subtag.bytes().all(|b| b.is_ascii_alphabetic()) {
            return Some(subtag.to_ascii_uppercase());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn country_to_locale_covers_core_countries_and_is_case_insensitive() {
        let cases = [
            ("US", "en-US"),
            ("us", "en-US"),
            ("GB", "en-GB"),
            ("DE", "de"),
            ("FR", "fr"),
            ("RU", "ru"),
            ("KZ", "ru"),
            ("BY", "ru"),
            ("ID", "id"),
            ("SG", "en-GB"),
            ("JP", "ja"),
            ("KR", "ko"),
            ("NL", "nl"),
            ("ES", "es"),
            ("IT", "it"),
            ("PL", "pl"),
            ("UA", "uk"),
            ("TR", "tr"),
            ("AE", "ar"),
            ("BR", "pt-BR"),
            ("CA", "en-GB"),
            ("AU", "en-GB"),
            ("IN", "en-GB"),
            ("TH", "th"),
            ("VN", "vi"),
            ("CZ", "cs"),
            ("SE", "sv"),
            ("NO", "nb"),
            ("FI", "fi"),
            ("CH", "de"),
            ("AT", "de"),
            ("IL", "he"),
            ("MX", "es-419"),
            ("AR", "es-419"),
            ("HK", "zh-TW"),
            ("TW", "zh-TW"),
            ("CN", "zh-CN"),
            ("MY", "ms"),
            ("PH", "en-US"),
            ("GE", "en-US"),
            ("AM", "en-US"),
            ("UZ", "en-US"),
            ("CY", "el"),
            ("GR", "el"),
            ("PT", "pt-PT"),
            ("BE", "nl"),
            ("DK", "da"),
            ("IE", "en-GB"),
            ("NZ", "en-GB"),
            ("ZA", "en-GB"),
            ("JM", "en-GB"),
            ("TT", "en-GB"),
            ("BS", "en-GB"),
            ("BB", "en-GB"),
            ("BZ", "en-GB"),
            ("GY", "en-GB"),
            ("ME", "sr"),
        ];
        for (iso2, expected) in cases {
            assert_eq!(locale_for_country(iso2), Some(expected), "iso2={iso2}");
            // Every country mapping must be idempotent under Chromium normalization.
            assert_eq!(
                normalize_chromium_locale(expected),
                expected,
                "locale_for_country({iso2}) must already be normalized"
            );
        }
        assert_eq!(locale_for_country("XX"), None);
        assert_eq!(locale_for_country("USA"), None);
        assert_eq!(locale_for_country(""), None);
    }

    #[test]
    fn normalize_chromium_locale_maps_rare_regional_and_base_locales_to_exact_chromium_packs() {
        let cases = [
            // 7 regional packs preserved 1-to-1 in Patched Chromium 155
            ("en-US", "en-US"),
            ("en-GB", "en-GB"),
            ("es-419", "es-419"),
            ("pt-BR", "pt-BR"),
            ("pt-PT", "pt-PT"),
            ("zh-CN", "zh-CN"),
            ("zh-TW", "zh-TW"),
            // Rare English regional tags -> en-GB / en-US (verified on Patched Chromium 155)
            ("en-SG", "en-GB"),
            ("en-IE", "en-GB"),
            ("en-AU", "en-GB"),
            ("en-CA", "en-GB"),
            ("en-NZ", "en-GB"),
            ("en-IN", "en-GB"),
            ("en-ZA", "en-GB"),
            ("en-JM", "en-GB"),
            ("en-TT", "en-GB"),
            ("en-GY", "en-GB"),
            ("en-BS", "en-GB"),
            ("en-BB", "en-GB"),
            ("en-BZ", "en-GB"),
            ("en-NG", "en-GB"),
            ("en-KE", "en-GB"),
            ("en-PH", "en-US"),
            ("en-GU", "en-US"),
            ("en", "en-US"),
            // Latin American Spanish -> es-419; Spain -> es
            ("es-MX", "es-419"),
            ("es-AR", "es-419"),
            ("es-CO", "es-419"),
            ("es-ES", "es"),
            ("es", "es"),
            // Chinese script / Hong Kong / Macau
            ("zh-HK", "zh-TW"),
            ("zh-MO", "zh-TW"),
            ("zh-Hant-TW", "zh-TW"),
            ("zh-Hans-CN", "zh-CN"),
            // Portuguese variants
            ("pt-AO", "pt-PT"),
            ("pt-MZ", "pt-PT"),
            ("pt", "pt-BR"),
            // Single-subtag Chromium packs (V8/ICU strips region from these)
            ("de-DE", "de"),
            ("de-AT", "de"),
            ("de-CH", "de"),
            ("fr-FR", "fr"),
            ("fr-CA", "fr"),
            ("ru-RU", "ru"),
            ("ru-KZ", "ru"),
            ("ja-JP", "ja"),
            ("ko-KR", "ko"),
            ("id-ID", "id"),
            ("th-TH", "th"),
            ("vi-VN", "vi"),
            ("tr-TR", "tr"),
            ("pl-PL", "pl"),
            ("nl-NL", "nl"),
            ("it-IT", "it"),
            ("uk-UA", "uk"),
            ("ar-AE", "ar"),
            ("he-IL", "he"),
            ("nb-NO", "nb"),
            ("no-NO", "nb"),
            ("sr-ME", "sr"),
            // Unsupported Chromium packs -> en-US
            ("ka-GE", "en-US"),
            ("hy-AM", "en-US"),
            ("is-IS", "en-US"),
            ("be-BY", "en-US"),
            ("", "en-US"),
            // Underscore / POSIX encoding tolerance
            ("en_SG.UTF-8", "en-GB"),
            ("de_DE.UTF-8", "de"),
        ];
        for (input, expected) in cases {
            assert_eq!(
                normalize_chromium_locale(input),
                expected,
                "normalize_chromium_locale({input:?})"
            );
        }
    }

    #[test]
    fn posix_utf8_locale_produces_valid_utf8_env_tags() {
        assert_eq!(posix_utf8_locale("en-SG"), "en_GB.UTF-8");
        assert_eq!(posix_utf8_locale("en-US"), "en_US.UTF-8");
        assert_eq!(posix_utf8_locale("de"), "de_DE.UTF-8");
        assert_eq!(posix_utf8_locale("de-DE"), "de_DE.UTF-8");
        assert_eq!(posix_utf8_locale("ru"), "ru_RU.UTF-8");
        assert_eq!(posix_utf8_locale("ja"), "ja_JP.UTF-8");
        assert_eq!(posix_utf8_locale("es-419"), "es_MX.UTF-8");
        assert_eq!(posix_utf8_locale("zh-CN"), "zh_CN.UTF-8");
        assert_eq!(posix_utf8_locale("zh-HK"), "zh_TW.UTF-8");
    }

    #[test]
    fn timezone_to_country_supports_standard_and_legacy_aliases() {
        let cases = [
            ("Europe/Kiev", "UA"),
            ("Europe/Kyiv", "UA"),
            ("Asia/Calcutta", "IN"),
            ("Asia/Kolkata", "IN"),
            ("US/Eastern", "US"),
            ("US/Central", "US"),
            ("US/Mountain", "US"),
            ("US/Pacific", "US"),
            ("Asia/Saigon", "VN"),
            ("Asia/Ho_Chi_Minh", "VN"),
            ("Asia/Makassar", "ID"),
            ("Asia/Jakarta", "ID"),
            ("Europe/Moscow", "RU"),
            ("America/New_York", "US"),
            ("America/Los_Angeles", "US"),
            ("Europe/Berlin", "DE"),
            ("Europe/London", "GB"),
            ("Asia/Singapore", "SG"),
            ("Asia/Tokyo", "JP"),
            ("Asia/Dubai", "AE"),
        ];
        for (tz, expected) in cases {
            assert_eq!(country_for_timezone(tz), Some(expected), "tz={tz}");
        }
        assert_eq!(country_for_timezone("Etc/UTC"), None);
    }

    #[test]
    fn locale_for_country_or_tz_prioritizes_country_then_tz_then_en_us() {
        assert_eq!(
            locale_for_country_or_tz(Some("DE"), Some("America/New_York")),
            "de"
        );
        assert_eq!(
            locale_for_country_or_tz(None, Some("Asia/Makassar")),
            "id"
        );
        assert_eq!(
            locale_for_country_or_tz(Some("SG"), Some("Asia/Singapore")),
            "en-GB"
        );
        assert_eq!(
            locale_for_country_or_tz(Some("ZZ"), Some("Europe/Kiev")),
            "uk"
        );
        assert_eq!(locale_for_country_or_tz(None, None), "en-US");
        assert_eq!(locale_for_country_or_tz(None, Some("Etc/UTC")), "en-US");
    }

    #[test]
    fn languages_for_locale_formats_fallbacks_correctly() {
        assert_eq!(
            languages_for_locale("ru-RU"),
            vec!["ru", "en-US", "en"]
        );
        assert_eq!(
            languages_for_locale("ru"),
            vec!["ru", "en-US", "en"]
        );
        assert_eq!(languages_for_locale("en-US"), vec!["en-US", "en"]);
        assert_eq!(languages_for_locale("en-GB"), vec!["en-GB", "en"]);
        assert_eq!(languages_for_locale("en-SG"), vec!["en-GB", "en"]);
        assert_eq!(
            languages_for_locale("es-MX"),
            vec!["es-419", "es", "en-US", "en"]
        );
        assert_eq!(
            languages_for_locale("zh-Hans-CN"),
            vec!["zh-CN", "zh", "en-US", "en"]
        );
        assert_eq!(languages_for_locale(""), vec!["en-US", "en"]);
    }

    #[test]
    fn locale_timezone_mismatch_warns_only_on_real_discrepancy() {
        assert!(locale_timezone_mismatch("en-US", "America/New_York").is_none());
        assert!(locale_timezone_mismatch("en-GB", "Asia/Singapore").is_none());
        assert!(locale_timezone_mismatch("en-GB", "Australia/Sydney").is_none());
        assert!(locale_timezone_mismatch("es-419", "America/Mexico_City").is_none());
        assert!(locale_timezone_mismatch("ru-RU", "Europe/Moscow").is_none());
        assert!(locale_timezone_mismatch("ru", "Europe/Moscow").is_none());
        assert!(locale_timezone_mismatch("de", "Europe/Berlin").is_none());
        assert!(locale_timezone_mismatch("de-DE", "Europe/Berlin").is_none());
        assert!(locale_timezone_mismatch("id-ID", "Asia/Makassar").is_none());
        assert!(locale_timezone_mismatch("zh-Hans-CN", "Asia/Shanghai").is_none());
        assert!(locale_timezone_mismatch("en", "Europe/Berlin").is_none());
        assert!(locale_timezone_mismatch("en-US", "Etc/UTC").is_none());

        let warn = locale_timezone_mismatch("ru-RU", "America/New_York")
            .expect("expected mismatch warning");
        assert!(warn.contains("RU"));
        assert!(warn.contains("US"));
        assert!(warn.contains("America/New_York"));

        let warn_bare = locale_timezone_mismatch("ru", "America/New_York")
            .expect("expected mismatch warning for bare ru in US");
        assert!(warn_bare.contains("US"));
        assert!(warn_bare.contains("America/New_York"));
    }

    #[test]
    fn system_timezone_returns_non_empty_trimmed_iana_name() {
        let tz = system_timezone();
        assert!(!tz.is_empty());
        assert_eq!(tz, tz.trim());
    }

    #[test]
    fn approx_coordinates_for_timezone_returns_valid_lat_lon() {
        for tz in [
            "America/New_York",
            "US/Pacific",
            "Europe/London",
            "Europe/Berlin",
            "Europe/Moscow",
            "Asia/Singapore",
            "Asia/Makassar",
            "Asia/Tokyo",
            "Asia/Dubai",
            "Europe/Kiev",
        ] {
            let (lat, lon) = approx_coordinates_for_timezone(tz)
                .unwrap_or_else(|| panic!("missing coordinates for {tz}"));
            assert!((-90.0..=90.0).contains(&lat), "lat out of range for {tz}");
            assert!((-180.0..=180.0).contains(&lon), "lon out of range for {tz}");
        }
    }
}
