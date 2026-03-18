rule upx_packed_binary 
{
    meta:
        author = "_raw_data_"
        tlp = "WHITE"

        version  = "1.0"
        created = "2021-07-01"
        modified = "2021-07-01"

        description = "Detects UPX packed file"
        
    strings:
        
        $upx0 = { 55 50 58 30 00 00 00 }
        $upx1 = { 55 50 58 31 00 00 00 }
        $upx2 = { 55 50 58 21 }

    condition:
        (
            (uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550)
                and
            (all of ($upx*))
            
        )
}