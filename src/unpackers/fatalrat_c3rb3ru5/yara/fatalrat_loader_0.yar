rule fatalrat_loader_0 {
    meta:
        author      = "c3rb3ru5d3d53c"
        description = "FatalRAT Loader"
        hash        = "bb56f20a2a0dec07dcde2cd7abf75eaf"
        reference   = "https://twitter.com/LittleRedBean2/status/1391012054228742148"
        type        = "malware.rat"
        created     = "2021-05-13"
        os          = "windows"
        tlp         = "white"
        rev         = 1
    strings:
        $decrypt_routine_0 = {55 8b ec 83 ec ?? 0f b6 4? ?? 99 b9 ?? ?? ?? ??
                              f7 f9 83 c2 ?? 88 5? ?? c7 4? ?? ?? ?? ?? ?? eb
                              ?? 8b 5? ?? 83 c2 01 89 5? ?? 8b 4? ?? 3b 4? ??
                              73 ?? 0f b6 4? ?? 8b 5? ?? 0f be 02 33 c1 8b 4?
                              ?? 88 01 0f b6 5? ?? 8b 4? ?? 0f be 08 03 ca 8b
                              5? ?? 88 0a 8b 4? ?? 83 c0 ?? 89 4? ?? eb ?? 8b
                              e5 5d c3}
        $get_password_0    = {83 c4 04 89 4? ?? 68 00 80 00 00 6a 00 8b 5? ?? 52 ff 15 ?? ?? ?? ?? 83 7? ?? 00 74}
        $zip_magic_0       = {50 4b 03 04}
        $config_0          = {74 ?? 81 ec ?? ?? ?? ?? b9 ?? ?? ?? ?? be ?? ??
                              ?? ?? 8b fc f3 a5 ff 5?}
    condition:
        uint16(0) == 0x5a4d and
        uint32(uint32(0x3c)) == 0x00004550 and
        $decrypt_routine_0 and
        $zip_magic_0 and
        $get_password_0 and
        $config_0
}