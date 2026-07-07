#Requires -Version 5.1
<#
.SYNOPSIS
    Office Scanner OneDrive 접속을 위한 SharePoint Sites.Selected 권한 관리 유틸리티.

.DESCRIPTION
    Microsoft Graph 위임 세션(Sites.FullControl.All, Application.Read.All)으로 특정
    드라이브/사이트에 앱(Sites.Selected) 권한을 grant / list / revoke 하고, SIEM 인계 전
    verify(앱 관리자 동의 + 해당 사이트 grant)를 확인한다. secret 불필요.

.EXAMPLE
    .\Manage-SitePermission.ps1 -Action grant  -Tenant contoso -Target alice@contoso.com -Personal -ClientId <appId>

.EXAMPLE
    .\Manage-SitePermission.ps1 -Action verify -Tenant contoso -Target alice@contoso.com -Personal -ClientId <appId>

.NOTES
    Tenant : SharePoint 테넌트 이름(*.sharepoint.com 앞부분). 접속 프로파일의 테넌트 ID(GUID)와 다름.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateSet('grant', 'list', 'revoke', 'verify')]
    [string]$Action,

    [Parameter(Mandatory)]
    [string]$Tenant,

    [Parameter(Mandatory)]
    [string]$Target,

    [switch]$Personal,

    [string]$ClientId,

    [string]$DisplayName = 'office-scanner',

    [string]$Role = 'read',

    [string]$PermissionId
)

$ErrorActionPreference = 'Stop'

# --- 모듈 준비 ---
if (-not (Get-Module -ListAvailable -Name Microsoft.Graph.Authentication)) {
    Install-Module Microsoft.Graph.Authentication -Scope CurrentUser -Force
}
Import-Module Microsoft.Graph.Authentication

# --- 로그인 (위임 세션) ---
if (-not (Get-MgContext)) {
    Connect-MgGraph -Scopes 'Sites.FullControl.All', 'Application.Read.All' -NoWelcome
}

# --- 대상 사이트 URI 구성 ---
if ($Personal) {
    $upn = $Target -replace '[@.]', '_'
    $siteUri = "https://graph.microsoft.com/v1.0/sites/$Tenant-my.sharepoint.com:/personal/$upn"
}
else {
    $siteUri = "https://graph.microsoft.com/v1.0/sites/$Tenant.sharepoint.com:/sites/$Target"
}

$siteId = (Invoke-MgGraphRequest -Method GET -Uri $siteUri).id
Write-Host "Site ID: $siteId" -ForegroundColor Yellow

$permUri = "https://graph.microsoft.com/v1.0/sites/$siteId/permissions"

switch ($Action) {

    'grant' {
        if (-not $ClientId) { throw 'grant requires -ClientId' }

        $body = @{
            roles               = @($Role)
            grantedToIdentities = @(
                @{ application = @{ id = $ClientId; displayName = $DisplayName } }
            )
        } | ConvertTo-Json -Depth 5

        $result = Invoke-MgGraphRequest -Method POST -Uri $permUri -Body $body
        Write-Host "Granted. Permission ID: $($result.id)" -ForegroundColor Green
    }

    'list' {
        (Invoke-MgGraphRequest -Method GET -Uri $permUri).value | ForEach-Object {
            [PSCustomObject]@{
                PermissionId = $_.id
                Roles        = ($_.roles -join ', ')
                AppName      = $_.grantedToIdentities[0].application.displayName
            }
        } | Format-Table -AutoSize
    }

    'revoke' {
        if (-not $PermissionId) { throw 'revoke requires -PermissionId' }

        Invoke-MgGraphRequest -Method DELETE -Uri "$permUri/$PermissionId"
        Write-Host 'Revoked.' -ForegroundColor Green
    }

    'verify' {
        if (-not $ClientId) { throw 'verify requires -ClientId' }

        # 앱 서비스 주체 + Microsoft Graph 서비스 주체(역할 id -> 이름 매핑)
        $sp = Invoke-MgGraphRequest -Method GET `
            -Uri "https://graph.microsoft.com/v1.0/servicePrincipals(appId='$ClientId')"
        $graph = Invoke-MgGraphRequest -Method GET `
            -Uri "https://graph.microsoft.com/v1.0/servicePrincipals(appId='00000003-0000-0000-c000-000000000000')"

        $map = @{}
        $graph.appRoles | ForEach-Object { $map[$_.id] = $_.value }

        # 1) 앱 권한(관리자 동의) 확인
        $roles = (Invoke-MgGraphRequest -Method GET `
                -Uri "https://graph.microsoft.com/v1.0/servicePrincipals/$($sp.id)/appRoleAssignments").value |
            Where-Object { $_.resourceId -eq $graph.id } |
            ForEach-Object { $map[$_.appRoleId] }

        if ($roles) {
            Write-Host "App consent OK: $($roles -join ', ')" -ForegroundColor Green
        }
        else {
            Write-Host 'App consent 없음 -> 앱 등록에서 Grant admin consent 필요' -ForegroundColor Red
        }

        # 2) 이 사이트 grant 확인
        $granted = (Invoke-MgGraphRequest -Method GET -Uri $permUri).value |
            Where-Object { $_.grantedToIdentities.application.id -eq $ClientId }

        if ($granted) {
            Write-Host "Site grant OK: $($granted.roles -join ', ')" -ForegroundColor Green
        }
        else {
            Write-Host 'Site grant 없음 -> grant 액션 필요' -ForegroundColor Red
        }
    }
}

# SIG # Begin signature block
# MIIzOQYJKoZIhvcNAQcCoIIzKjCCMyYCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCCRJCjOpXn9gUgd
# 5RX+YGOu9ZqKjbLjgHsG4aLUi2hb7KCCLGkwggVvMIIEV6ADAgECAhBI/JO0YFWU
# jTanyYqJ1pQWMA0GCSqGSIb3DQEBDAUAMHsxCzAJBgNVBAYTAkdCMRswGQYDVQQI
# DBJHcmVhdGVyIE1hbmNoZXN0ZXIxEDAOBgNVBAcMB1NhbGZvcmQxGjAYBgNVBAoM
# EUNvbW9kbyBDQSBMaW1pdGVkMSEwHwYDVQQDDBhBQUEgQ2VydGlmaWNhdGUgU2Vy
# dmljZXMwHhcNMjEwNTI1MDAwMDAwWhcNMjgxMjMxMjM1OTU5WjBWMQswCQYDVQQG
# EwJHQjEYMBYGA1UEChMPU2VjdGlnbyBMaW1pdGVkMS0wKwYDVQQDEyRTZWN0aWdv
# IFB1YmxpYyBDb2RlIFNpZ25pbmcgUm9vdCBSNDYwggIiMA0GCSqGSIb3DQEBAQUA
# A4ICDwAwggIKAoICAQCN55QSIgQkdC7/FiMCkoq2rjaFrEfUI5ErPtx94jGgUW+s
# hJHjUoq14pbe0IdjJImK/+8Skzt9u7aKvb0Ffyeba2XTpQxpsbxJOZrxbW6q5KCD
# J9qaDStQ6Utbs7hkNqR+Sj2pcaths3OzPAsM79szV+W+NDfjlxtd/R8SPYIDdub7
# P2bSlDFp+m2zNKzBenjcklDyZMeqLQSrw2rq4C+np9xu1+j/2iGrQL+57g2extme
# me/G3h+pDHazJyCh1rr9gOcB0u/rgimVcI3/uxXP/tEPNqIuTzKQdEZrRzUTdwUz
# T2MuuC3hv2WnBGsY2HH6zAjybYmZELGt2z4s5KoYsMYHAXVn3m3pY2MeNn9pib6q
# RT5uWl+PoVvLnTCGMOgDs0DGDQ84zWeoU4j6uDBl+m/H5x2xg3RpPqzEaDux5mcz
# mrYI4IAFSEDu9oJkRqj1c7AGlfJsZZ+/VVscnFcax3hGfHCqlBuCF6yH6bbJDoEc
# QNYWFyn8XJwYK+pF9e+91WdPKF4F7pBMeufG9ND8+s0+MkYTIDaKBOq3qgdGnA2T
# OglmmVhcKaO5DKYwODzQRjY1fJy67sPV+Qp2+n4FG0DKkjXp1XrRtX8ArqmQqsV/
# AZwQsRb8zG4Y3G9i/qZQp7h7uJ0VP/4gDHXIIloTlRmQAOka1cKG8eOO7F/05QID
# AQABo4IBEjCCAQ4wHwYDVR0jBBgwFoAUoBEKIz6W8Qfs4q8p74Klf9AwpLQwHQYD
# VR0OBBYEFDLrkpr/NZZILyhAQnAgNpFcF4XmMA4GA1UdDwEB/wQEAwIBhjAPBgNV
# HRMBAf8EBTADAQH/MBMGA1UdJQQMMAoGCCsGAQUFBwMDMBsGA1UdIAQUMBIwBgYE
# VR0gADAIBgZngQwBBAEwQwYDVR0fBDwwOjA4oDagNIYyaHR0cDovL2NybC5jb21v
# ZG9jYS5jb20vQUFBQ2VydGlmaWNhdGVTZXJ2aWNlcy5jcmwwNAYIKwYBBQUHAQEE
# KDAmMCQGCCsGAQUFBzABhhhodHRwOi8vb2NzcC5jb21vZG9jYS5jb20wDQYJKoZI
# hvcNAQEMBQADggEBABK/oe+LdJqYRLhpRrWrJAoMpIpnuDqBv0WKfVIHqI0fTiGF
# OaNrXi0ghr8QuK55O1PNtPvYRL4G2VxjZ9RAFodEhnIq1jIV9RKDwvnhXRFAZ/ZC
# J3LFI+ICOBpMIOLbAffNRk8monxmwFE2tokCVMf8WPtsAO7+mKYulaEMUykfb9gZ
# pk+e96wJ6l2CxouvgKe9gUhShDHaMuwV5KZMPWw5c9QLhTkg4IUaaOGnSDip0TYl
# d8GNGRbFiExmfS9jzpjoad+sPKhdnckcW67Y8y90z7h+9teDnRGWYpquRRPaf9xH
# +9/DUp/mBlXpnYzyOmJRvOwkDynUWICE5EV7WtgwggYaMIIEAqADAgECAhBiHW0M
# UgGeO5B5FSCJIRwKMA0GCSqGSIb3DQEBDAUAMFYxCzAJBgNVBAYTAkdCMRgwFgYD
# VQQKEw9TZWN0aWdvIExpbWl0ZWQxLTArBgNVBAMTJFNlY3RpZ28gUHVibGljIENv
# ZGUgU2lnbmluZyBSb290IFI0NjAeFw0yMTAzMjIwMDAwMDBaFw0zNjAzMjEyMzU5
# NTlaMFQxCzAJBgNVBAYTAkdCMRgwFgYDVQQKEw9TZWN0aWdvIExpbWl0ZWQxKzAp
# BgNVBAMTIlNlY3RpZ28gUHVibGljIENvZGUgU2lnbmluZyBDQSBSMzYwggGiMA0G
# CSqGSIb3DQEBAQUAA4IBjwAwggGKAoIBgQCbK51T+jU/jmAGQ2rAz/V/9shTUxjI
# ztNsfvxYB5UXeWUzCxEeAEZGbEN4QMgCsJLZUKhWThj/yPqy0iSZhXkZ6Pg2A2NV
# DgFigOMYzB2OKhdqfWGVoYW3haT29PSTahYkwmMv0b/83nbeECbiMXhSOtbam+/3
# 6F09fy1tsB8je/RV0mIk8XL/tfCK6cPuYHE215wzrK0h1SWHTxPbPuYkRdkP05Zw
# mRmTnAO5/arnY83jeNzhP06ShdnRqtZlV59+8yv+KIhE5ILMqgOZYAENHNX9SJDm
# +qxp4VqpB3MV/h53yl41aHU5pledi9lCBbH9JeIkNFICiVHNkRmq4TpxtwfvjsUe
# dyz8rNyfQJy/aOs5b4s+ac7IH60B+Ja7TVM+EKv1WuTGwcLmoU3FpOFMbmPj8pz4
# 4MPZ1f9+YEQIQty/NQd/2yGgW+ufflcZ/ZE9o1M7a5Jnqf2i2/uMSWymR8r2oQBM
# dlyh2n5HirY4jKnFH/9gRvd+QOfdRrJZb1sCAwEAAaOCAWQwggFgMB8GA1UdIwQY
# MBaAFDLrkpr/NZZILyhAQnAgNpFcF4XmMB0GA1UdDgQWBBQPKssghyi47G9IritU
# pimqF6TNDDAOBgNVHQ8BAf8EBAMCAYYwEgYDVR0TAQH/BAgwBgEB/wIBADATBgNV
# HSUEDDAKBggrBgEFBQcDAzAbBgNVHSAEFDASMAYGBFUdIAAwCAYGZ4EMAQQBMEsG
# A1UdHwREMEIwQKA+oDyGOmh0dHA6Ly9jcmwuc2VjdGlnby5jb20vU2VjdGlnb1B1
# YmxpY0NvZGVTaWduaW5nUm9vdFI0Ni5jcmwwewYIKwYBBQUHAQEEbzBtMEYGCCsG
# AQUFBzAChjpodHRwOi8vY3J0LnNlY3RpZ28uY29tL1NlY3RpZ29QdWJsaWNDb2Rl
# U2lnbmluZ1Jvb3RSNDYucDdjMCMGCCsGAQUFBzABhhdodHRwOi8vb2NzcC5zZWN0
# aWdvLmNvbTANBgkqhkiG9w0BAQwFAAOCAgEABv+C4XdjNm57oRUgmxP/BP6YdURh
# w1aVcdGRP4Wh60BAscjW4HL9hcpkOTz5jUug2oeunbYAowbFC2AKK+cMcXIBD0Zd
# OaWTsyNyBBsMLHqafvIhrCymlaS98+QpoBCyKppP0OcxYEdU0hpsaqBBIZOtBajj
# cw5+w/KeFvPYfLF/ldYpmlG+vd0xqlqd099iChnyIMvY5HexjO2AmtsbpVn0OhNc
# WbWDRF/3sBp6fWXhz7DcML4iTAWS+MVXeNLj1lJziVKEoroGs9Mlizg0bUMbOalO
# hOfCipnx8CaLZeVme5yELg09Jlo8BMe80jO37PU8ejfkP9/uPak7VLwELKxAMcJs
# zkyeiaerlphwoKx1uHRzNyE6bxuSKcutisqmKL5OTunAvtONEoteSiabkPVSZ2z7
# 6mKnzAfZxCl/3dq3dUNw4rg3sTCggkHSRqTqlLMS7gjrhTqBmzu1L90Y1KWN/Y5J
# KdGvspbOrTfOXyXvmPL6E52z1NZJ6ctuMFBQZH3pwWvqURR8AgQdULUvrxjUYbHH
# j95Ejza63zdrEcxWLDX6xWls/GDnVNueKjWUH3fTv1Y8Wdho698YADR7TNx8X8z2
# Bev6SivBBOHY+uqiirZtg0y9ShQoPzmCcn63Syatatvx157YK9hlcPmVoa1oDE5/
# L9Uo2bC5a4CH2RwwggY4MIIEoKADAgECAhAq30fXDQroF5gttjE4Vlv6MA0GCSqG
# SIb3DQEBDAUAMFQxCzAJBgNVBAYTAkdCMRgwFgYDVQQKEw9TZWN0aWdvIExpbWl0
# ZWQxKzApBgNVBAMTIlNlY3RpZ28gUHVibGljIENvZGUgU2lnbmluZyBDQSBSMzYw
# HhcNMjYwNTExMDAwMDAwWhcNMjcwNjEzMjM1OTU5WjBPMQswCQYDVQQGEwJLUjEO
# MAwGA1UECAwFU2VvdWwxFzAVBgNVBAoMDkxvZ3ByZXNzbyBJbmMuMRcwFQYDVQQD
# DA5Mb2dwcmVzc28gSW5jLjCCAiIwDQYJKoZIhvcNAQEBBQADggIPADCCAgoCggIB
# AKSiaINOjKecW+KOYiESvYTrvyaHOrzL0snIYLebH2lBmr1FI2pMivhyAIjHlCVx
# GifWnnwQOolN62g2+2VEtckVZrRZu9PusW83u4VfQQwBIE4Ask+QNas7mM03vNGB
# jL31ty7K6lUeNQds9JhQ1vG2w0TVqcJGoeJW77FdS14pd7b2X6zGviM4GhrJtg0q
# AT+Oga6nqnBEXvRWBTV+4wtf5QOAeEqWbSi3YoBgb5n4q4xjwI4f2GcsG2LmbX7m
# Tm/n5XVmw+5IKr/ALUPowgXaq4eInSbZCtHQueL+R6DYGpAz7ktUam16xB0s/CVl
# 3h+mNr8A/BwuwMYzCoqnfdJZvXnmiEgo4H7WpZD1xWVqTpdyFz5RHi1AGbJ/T8sL
# 8y1NRJb8HHLojSWTOlMQDDm3vINtgR5AbJdLn5APYLI02YRz1e68XaKg1ZP5Iav1
# 626mNTYgZ832abyGAK2eqa40pkeURG5ylyz9AhC8BoAwsz9caUv3D/PrpLQcl2Vv
# K/eyfQN/jxhiSvODWePgT0Z998v2pi9gtrGNHeHZuqWXHrGpO/LL1HSBMbUruHdb
# rcLogWL5b6t+0fWR6fBll9kCQqkfMsydkJLOzWU3AwlrC1EWeVolPG/ViGjTZUnz
# GCu4zQ1mTuYjLoqYf0Acvx3Vv51irJB17A6uiubEu5F1AgMBAAGjggGJMIIBhTAf
# BgNVHSMEGDAWgBQPKssghyi47G9IritUpimqF6TNDDAdBgNVHQ4EFgQUEAOLONGp
# eNkleR55By61HM4XK2EwDgYDVR0PAQH/BAQDAgeAMAwGA1UdEwEB/wQCMAAwEwYD
# VR0lBAwwCgYIKwYBBQUHAwMwSgYDVR0gBEMwQTA1BgwrBgEEAbIxAQIBAwIwJTAj
# BggrBgEFBQcCARYXaHR0cHM6Ly9zZWN0aWdvLmNvbS9DUFMwCAYGZ4EMAQQBMEkG
# A1UdHwRCMEAwPqA8oDqGOGh0dHA6Ly9jcmwuc2VjdGlnby5jb20vU2VjdGlnb1B1
# YmxpY0NvZGVTaWduaW5nQ0FSMzYuY3JsMHkGCCsGAQUFBwEBBG0wazBEBggrBgEF
# BQcwAoY4aHR0cDovL2NydC5zZWN0aWdvLmNvbS9TZWN0aWdvUHVibGljQ29kZVNp
# Z25pbmdDQVIzNi5jcnQwIwYIKwYBBQUHMAGGF2h0dHA6Ly9vY3NwLnNlY3RpZ28u
# Y29tMA0GCSqGSIb3DQEBDAUAA4IBgQAVXmTxpuHRNyR1ybclXiZ2DOoy22/jz6Jb
# r1VMyvQNrv5UdMm2cXlLmHx3KR5KgSdnWdKnhYrEwLMR52N4KAd/AznOM6rdYZBg
# 1nczz4QH2xWh7Iu1KxW5pukzSl5/GKodY0c2M/Zhp7VnnkPx3ybwAQ92SpBsRy6c
# S1ZWqks7zNtL0Z9wQHJrPkh6szTmuxwdYV9pCQR2fP1dmCVuFPpcYZQhwrUT1Ji9
# VRoTCaw9uRXs/0gjZVnCq+Z6NuIMCv0JY0h3L28cPPaIdMrhM7A+papwM5Rur0df
# S9wE+CrKuuhUAKwD1Xv+dvjEO5phLovdrjJ5RV54YP5/HCRxoK+WqGv9cmV62EI2
# 5AMrSjw8ut7cBGmLSEdfrUOh8MQYeLMB2FKZXRqx8/21bcfrT+lRp45hx5+IaRln
# Zy74pQpT76f3AAw+PC3yLP623uyi1v+wklUXXzr/yvF4J5JEzx1+igI31ZcksDbK
# UCDFW4b47L31QYPBrmEiki+zRe2m5MQwggaBMIIEaaADAgECAhACfDkBDKdawzq1
# 7g1UDvnlMA0GCSqGSIb3DQEBDAUAMIGIMQswCQYDVQQGEwJVUzETMBEGA1UECBMK
# TmV3IEplcnNleTEUMBIGA1UEBxMLSmVyc2V5IENpdHkxHjAcBgNVBAoTFVRoZSBV
# U0VSVFJVU1QgTmV0d29yazEuMCwGA1UEAxMlVVNFUlRydXN0IFJTQSBDZXJ0aWZp
# Y2F0aW9uIEF1dGhvcml0eTAeFw0yMTAzMjIwMDAwMDBaFw0zODAxMTgyMzU5NTla
# MFYxCzAJBgNVBAYTAkdCMRgwFgYDVQQKEw9TZWN0aWdvIExpbWl0ZWQxLTArBgNV
# BAMTJFNlY3RpZ28gUHVibGljIENvZGUgU2lnbmluZyBSb290IFI0NjCCAiIwDQYJ
# KoZIhvcNAQEBBQADggIPADCCAgoCggIBAI3nlBIiBCR0Lv8WIwKSirauNoWsR9Qj
# kSs+3H3iMaBRb6yEkeNSirXilt7Qh2MkiYr/7xKTO327toq9vQV/J5trZdOlDGmx
# vEk5mvFtbqrkoIMn2poNK1DpS1uzuGQ2pH5KPalxq2Gzc7M8Cwzv2zNX5b40N+OX
# G139HxI9ggN25vs/ZtKUMWn6bbM0rMF6eNySUPJkx6otBKvDaurgL6en3G7X6P/a
# IatAv7nuDZ7G2Z6Z78beH6kMdrMnIKHWuv2A5wHS7+uCKZVwjf+7Fc/+0Q82oi5P
# MpB0RmtHNRN3BTNPYy64LeG/ZacEaxjYcfrMCPJtiZkQsa3bPizkqhiwxgcBdWfe
# beljYx42f2mJvqpFPm5aX4+hW8udMIYw6AOzQMYNDzjNZ6hTiPq4MGX6b8fnHbGD
# dGk+rMRoO7HmZzOatgjggAVIQO72gmRGqPVzsAaV8mxln79VWxycVxrHeEZ8cKqU
# G4IXrIfptskOgRxA1hYXKfxcnBgr6kX1773VZ08oXgXukEx658b00Pz6zT4yRhMg
# NooE6reqB0acDZM6CWaZWFwpo7kMpjA4PNBGNjV8nLruw9X5Cnb6fgUbQMqSNenV
# etG1fwCuqZCqxX8BnBCxFvzMbhjcb2L+plCnuHu4nRU//iAMdcgiWhOVGZAA6RrV
# wobx447sX/TlAgMBAAGjggEWMIIBEjAfBgNVHSMEGDAWgBRTeb9aqitKz1SA4dib
# wJ3ysgNmyzAdBgNVHQ4EFgQUMuuSmv81lkgvKEBCcCA2kVwXheYwDgYDVR0PAQH/
# BAQDAgGGMA8GA1UdEwEB/wQFMAMBAf8wEwYDVR0lBAwwCgYIKwYBBQUHAwMwEQYD
# VR0gBAowCDAGBgRVHSAAMFAGA1UdHwRJMEcwRaBDoEGGP2h0dHA6Ly9jcmwudXNl
# cnRydXN0LmNvbS9VU0VSVHJ1c3RSU0FDZXJ0aWZpY2F0aW9uQXV0aG9yaXR5LmNy
# bDA1BggrBgEFBQcBAQQpMCcwJQYIKwYBBQUHMAGGGWh0dHA6Ly9vY3NwLnVzZXJ0
# cnVzdC5jb20wDQYJKoZIhvcNAQEMBQADggIBAF8dgc5S+2H7jdJx4S0jhiqCeUq4
# +hoT7W5w6yS+qe9r/IsIPgFlPh1gsS3Thgbeb6F5/5ld0Qp4WxwBml7gR6yqw8H5
# fsh8eFONLbI7XlXAW0Z0HnpZfseAXIsyZoSAn00qMVVo4VlviYhK1x1qaVLmINsV
# cVQYa0iUh22DL6eF2k9dHhMv7PXpBjg8cPv5pnknr/Py4P3CmfMjWMXt4X7sj96S
# 8IKIvDm8VhVyq+U5WIj1Vmadi0ODUcB1MI6o9s+FWrNL4pF+3Hz5UaYkJOlVPE6a
# Rbu5dt0MM5IbnvZk8NZRTiVwdzCd9pHXMqhvm7i69uCKCp76mn5uaJbrbxarHXvv
# kb0uqJbbp+gEKZ4cursBiWu3fcoBbT+ihxZXwUXT8FJFjmSKr0geH8JO360CNeMD
# DLREu2xfJ+8SOIrNpBbxbZBTW2UslVdWYuZ83EaUksbrlG91H1ylkTXQHwpaV4eb
# op81Z9xiZ1MVuDVOlXwGH0WElxfE6NutmlA5Nppv2BPHKo7M54PeapSYeNv76WDq
# T2DKnaoQ5qpj6Z8nX/BziKe27eoJEVGIRAXmaOGui+F7RLY1iDCMNaOVy0g7XBnX
# cLCrnGPLRbu2LLeQeKDFkEXQy6oeSu0TWTeNNthl23qaJ+yFDS6I//sLVSn+BkyE
# a9wB8rHF2cTTmhMkMIIGgjCCBGqgAwIBAgIQNsKwvXwbOuejs902y8l1aDANBgkq
# hkiG9w0BAQwFADCBiDELMAkGA1UEBhMCVVMxEzARBgNVBAgTCk5ldyBKZXJzZXkx
# FDASBgNVBAcTC0plcnNleSBDaXR5MR4wHAYDVQQKExVUaGUgVVNFUlRSVVNUIE5l
# dHdvcmsxLjAsBgNVBAMTJVVTRVJUcnVzdCBSU0EgQ2VydGlmaWNhdGlvbiBBdXRo
# b3JpdHkwHhcNMjEwMzIyMDAwMDAwWhcNMzgwMTE4MjM1OTU5WjBXMQswCQYDVQQG
# EwJHQjEYMBYGA1UEChMPU2VjdGlnbyBMaW1pdGVkMS4wLAYDVQQDEyVTZWN0aWdv
# IFB1YmxpYyBUaW1lIFN0YW1waW5nIFJvb3QgUjQ2MIICIjANBgkqhkiG9w0BAQEF
# AAOCAg8AMIICCgKCAgEAiJ3YuUVnnR3d6LkmgZpUVMB8SQWbzFoVD9mUEES0QUCB
# dxSZqdTkdizICFNeINCSJS+lV1ipnW5ihkQyC0cRLWXUJzodqpnMRs46npiJPHrf
# LBOifjfhpdXJ2aHHsPHggGsCi7uE0awqKggE/LkYw3sqaBia67h/3awoqNvGqiFR
# J+OTWYmUCO2GAXsePHi+/JUNAax3kpqstbl3vcTdOGhtKShvZIvjwulRH87rbukN
# yHGWX5tNK/WABKf+Gnoi4cmisS7oSimgHUI0Wn/4elNd40BFdSZ1EwpuddZ+Wr7+
# Dfo0lcHflm/FDDrOJ3rWqauUP8hsokDoI7D/yUVI9DAE/WK3Jl3C4LKwIpn1mNzM
# yptRwsXKrop06m7NUNHdlTDEMovXAIDGAvYynPt5lutv8lZeI5w3MOlCybAZDpK3
# Dy1MKo+6aEtE9vtiTMzz/o2dYfdP0KWZwZIXbYsTIlg1YIetCpi5s14qiXOpRsKq
# FKqav9R1R5vj3NgevsAsvxsAnI8Oa5s2oy25qhsoBIGo/zi6GpxFj+mOdh35Xn91
# y72J4RGOJEoqzEIbW3q0b2iPuWLA911cRxgY5SJYubvjay3nSMbBPPFsyl6mY4/W
# YucmyS9lo3l7jk27MAe145GWxK4O3m3gEFEIkv7kRmefDR7Oe2T1HxAnICQvr9sC
# AwEAAaOCARYwggESMB8GA1UdIwQYMBaAFFN5v1qqK0rPVIDh2JvAnfKyA2bLMB0G
# A1UdDgQWBBT2d2rdP/0BE/8WoWyCAi/QCj0UJTAOBgNVHQ8BAf8EBAMCAYYwDwYD
# VR0TAQH/BAUwAwEB/zATBgNVHSUEDDAKBggrBgEFBQcDCDARBgNVHSAECjAIMAYG
# BFUdIAAwUAYDVR0fBEkwRzBFoEOgQYY/aHR0cDovL2NybC51c2VydHJ1c3QuY29t
# L1VTRVJUcnVzdFJTQUNlcnRpZmljYXRpb25BdXRob3JpdHkuY3JsMDUGCCsGAQUF
# BwEBBCkwJzAlBggrBgEFBQcwAYYZaHR0cDovL29jc3AudXNlcnRydXN0LmNvbTAN
# BgkqhkiG9w0BAQwFAAOCAgEADr5lQe1oRLjlocXUEYfktzsljOt+2sgXke3Y8UPE
# ooU5y39rAARaAdAxUeiX1ktLJ3+lgxtoLQhn5cFb3GF2SSZRX8ptQ6IvuD3wz/LN
# HKpQ5nX8hjsDLRhsyeIiJsms9yAWnvdYOdEMq1W61KE9JlBkB20XBee6JaXx4UBE
# rc+YuoSb1SxVf7nkNtUjPfcxuFtrQdRMRi/fInV/AobE8Gw/8yBMQKKaHt5eia8y
# bT8Y/Ffa6HAJyz9gvEOcF1VWXG8OMeM7Vy7Bs6mSIkYeYtddU1ux1dQLbEGur18u
# t97wgGwDiGinCwKPyFO7ApcmVJOtlw9FVJxw/mL1TbyBns4zOgkaXFnnfzg4qbSv
# nrwyj1NiurMp4pmAWjR+Pb/SIduPnmFzbSN/G8reZCL4fvGlvPFk4Uab/JVCSmj5
# 9+/mB2Gn6G/UYOy8k60mKcmaAZsEVkhOFuoj4we8CYyaR9vd9PGZKSinaZIkvVjb
# H/3nlLb0a7SBIkiRzfPfS9T+JesylbHa1LtRV9U/7m0q7Ma2CQ/t392ioOssXW7o
# KLdOmMBl14suVFBmbzrt5V5cQPnwtd3UOTpS9oCG+ZZheiIvPgkDmA8FzPsnfXW5
# qHELB43ET7HHFHeRPRYrMBKjkb8/IN7Po0d0hQoF4TeMM+zYAJzoKQnVKOLg8pZV
# PT8wgganMIIEj6ADAgECAhEAkKwIciD9xafEa1zHDfc9BjANBgkqhkiG9w0BAQwF
# ADBXMQswCQYDVQQGEwJHQjEYMBYGA1UEChMPU2VjdGlnbyBMaW1pdGVkMS4wLAYD
# VQQDEyVTZWN0aWdvIFB1YmxpYyBUaW1lIFN0YW1waW5nIFJvb3QgUjQ2MB4XDTI2
# MDMyNTAwMDAwMFoXDTQxMDMyNDIzNTk1OVowVTELMAkGA1UEBhMCR0IxGDAWBgNV
# BAoTD1NlY3RpZ28gTGltaXRlZDEsMCoGA1UEAxMjU2VjdGlnbyBQdWJsaWMgVGlt
# ZSBTdGFtcGluZyBDQSBSNDEwggIiMA0GCSqGSIb3DQEBAQUAA4ICDwAwggIKAoIC
# AQCu5EqiAa2CHGL5Zi1bmgPM8NUXwYZJ+BtQqHps43GLTC+sjVLypsBh+8uv+TLk
# gtVGD//vSmA0qrzELf9YRCh2MTAA/aGaQZKGg0BRCmziR3pbCnvgWjtGXBDUyn3j
# 3K2lZAO8KxgFtlxwOYEAkL+CCqK4v9zzTl8ZwzDpPMiDIFa5THk8an1ieF5I09cX
# NrPQw+1ER1liThaG0z6FrOpqwxZWmPRZQBw2E32878UB1bL0Zp91vuWZgsMpNNiP
# CoBj0/1F+LE8+NRokfqacFI0F2tftrRB2W7HQClLR9zjxFbWb5be2rceIfNyHUUf
# KGIvMI2NzoxSlxXnFqUG887D8W1Cj8DFok688JKxWvHR/9aQykSbd+9Vutj36ij2
# sgq/125wTpUZ/AgC0ph50bRs7gFrUyaXE9wSsOqMvCCC+sEm7vd/BemSG0TSHNXS
# myCba+FCzekeWX03TRIcF3Laqd0Rw24OH7jpei4zaGhcI7nfdhBA4c8RScxNY6je
# HLHHmSMMTk9Wqn7H4dLhUBP5YEwbgbN4uv1i9ltTnHli8t1xHV0StX9BFgrnmunT
# X19kUXY1H5ORJbRZyZDdvm1oZyteDj0SnMozr+YSmdIleDUTXdfoY7b2taz8s2+Q
# bOxLxcahEIYGWzqu6h955tKwcANHcZ4gTmAhT3btuOiQsQIDAQABo4IBbjCCAWow
# HwYDVR0jBBgwFoAU9ndq3T/9ARP/FqFsggIv0Ao9FCUwHQYDVR0OBBYEFDp0pQxn
# xkJQwv21/Me7KTSC9Hq5MA4GA1UdDwEB/wQEAwIBhjASBgNVHRMBAf8ECDAGAQH/
# AgEAMBMGA1UdJQQMMAoGCCsGAQUFBwMIMCMGA1UdIAQcMBowCAYGZ4EMAQQCMA4G
# DCsGAQQBsjEBAgEDCDBMBgNVHR8ERTBDMEGgP6A9hjtodHRwOi8vY3JsLnNlY3Rp
# Z28uY29tL1NlY3RpZ29QdWJsaWNUaW1lU3RhbXBpbmdSb290UjQ2LmNybDB8Bggr
# BgEFBQcBAQRwMG4wRwYIKwYBBQUHMAKGO2h0dHA6Ly9jcnQuc2VjdGlnby5jb20v
# U2VjdGlnb1B1YmxpY1RpbWVTdGFtcGluZ1Jvb3RSNDYucDdjMCMGCCsGAQUFBzAB
# hhdodHRwOi8vb2NzcC5zZWN0aWdvLmNvbTANBgkqhkiG9w0BAQwFAAOCAgEAMt5S
# R2bxngNm+N8oc6Gq76Gx1c235fkX7jw8Ho9MAkJGADerHE7dhsBXttqmzgr/7ZZa
# hZSykGRPhPY1crj028kB8KzO0dKC2qQBAwtfgqMLKkkX/6bYq2uT33eD6ByAp2/X
# KD0LcmZh0kKecvSBr6ln9ajX6u1dnx2fA7xEKy1M3qBhfQSUWLtjs2nFt0ELVLpt
# zTlX9ID0cL+iOPfdboZ3CelT+JXKVKR2Sge0d4YiFAtPZkfSo8z1Z1x7y/Z9mwMI
# lBAnyuWXs4YsNuxdrYIt/QxE31PDOJ9DesS4Bc7H9OTORlEV/AvfiF/VepKZpira
# 1MzLYuCw+uoLZn/pkpvd+CvNTS+mEHjBJNa6WK1j8qXFu+jIq+sG9QILHiyB6p/x
# pHrkJu8zkw393+VqF9eKlTY2VjRxdycZLrVemZ4Yp3wi33b+W58CllH3HqjmowlZ
# 7SOrgmx8YwYOkgrHsXOQHyBp6O4FRb8In0+FzjT7ElGie9V7CfhL3IlVFZ4zjuKs
# ZtH1iU3fGu4z/JnOGT6sCb0BbTqe/uhvpFCQBdH5xPGIA/LrbQUXjU2tWJgHhTIq
# nN/HvHyOHi5tM4zP3nhgh2rJ6Kqq2xsHBeNYs/R18xQ8DeIg+c90Eoaeh0YlN1KU
# 8AyYol3K9M+qY5ez8syd/7ZlrRnoVewgH3P1pcswggbiMIIEyqADAgECAhEA507y
# VbBQT/rbpt/3/IujFTANBgkqhkiG9w0BAQwFADBVMQswCQYDVQQGEwJHQjEYMBYG
# A1UEChMPU2VjdGlnbyBMaW1pdGVkMSwwKgYDVQQDEyNTZWN0aWdvIFB1YmxpYyBU
# aW1lIFN0YW1waW5nIENBIFI0MTAeFw0yNjAzMjUwMDAwMDBaFw0zNzA2MjQyMzU5
# NTlaMHIxCzAJBgNVBAYTAkdCMRcwFQYDVQQIEw5HcmVhdGVyIExvbmRvbjEYMBYG
# A1UEChMPU2VjdGlnbyBMaW1pdGVkMTAwLgYDVQQDEydTZWN0aWdvIFB1YmxpYyBU
# aW1lIFN0YW1waW5nIFNpZ25lciBSMzcwggIiMA0GCSqGSIb3DQEBAQUAA4ICDwAw
# ggIKAoICAQCy/8NtS9xQ2UUtBRF32bj7VK3n4m50Uqjk/zTciSziYV40H1LKah0/
# oEklYG42E4VCP3DvsBUB6DmpCkDZ0jCnZBPIEevaH15ZJOQwFWP2ZXr5YjlJpb68
# Nlbs+ElNvKx32/1YHde3qqUSLybjulxPLz6T85+HOIqK7M1Bep8LspyhEP/q6nw5
# kGxTSrGvufmeH+JF8CnVBcVMFA40FlIYh0cDJVFhhfTfdWgLy/vWuLMQoKkf3s/F
# vByf16r0rtbyHm/iemwxSioJL9zyZDDKUNAbHXl0dhXo2VxUV2NcPXWXuoKsjL+6
# cfk6Vm2DHnxAlFdFsaBDIF1JOkSnC6PeLlBznZn2buF3vIIYJcq6N/zeFRCk4/HX
# Dz7zgRsRRMdUB+rhyk5FoZaBjw0nLq3GZ3fClLUx5es5pUAxzNODMBn7JkFYip2B
# AGBPER5eV0ROhk6tGTG+fUiMiV+vgjg1YnP5FvnYWyEtWeQD/B2hp3vz0RvtdkM0
# p3igyadzrfpOBq5ppVk/YsuhTQkP99ivneHAGfi5e7lmxJ+meoBPrRLuzMmb81rz
# zbESjJHMsn5RVtc6Ucs7rcMqQC13PUIO7BbGBETV2ufCmV6lPTp3P7XJOvmnUCRT
# PbVvMTpxP/z+SOHg4/OCBhiqs4FA9+4oQvlkk9w32NGASli9GWrm5wIDAQABo4IB
# jjCCAYowHwYDVR0jBBgwFoAUOnSlDGfGQlDC/bX8x7spNIL0erkwHQYDVR0OBBYE
# FGEQ6XoSr1HEhdTyz6R0D1DNIK/4MA4GA1UdDwEB/wQEAwIGwDAMBgNVHRMBAf8E
# AjAAMBYGA1UdJQEB/wQMMAoGCCsGAQUFBwMIMEoGA1UdIARDMEEwCAYGZ4EMAQQC
# MDUGDCsGAQQBsjEBAgEDCDAlMCMGCCsGAQUFBwIBFhdodHRwczovL3NlY3RpZ28u
# Y29tL0NQUzBKBgNVHR8EQzBBMD+gPaA7hjlodHRwOi8vY3JsLnNlY3RpZ28uY29t
# L1NlY3RpZ29QdWJsaWNUaW1lU3RhbXBpbmdDQVI0MS5jcmwwegYIKwYBBQUHAQEE
# bjBsMEUGCCsGAQUFBzAChjlodHRwOi8vY3J0LnNlY3RpZ28uY29tL1NlY3RpZ29Q
# dWJsaWNUaW1lU3RhbXBpbmdDQVI0MS5jcnQwIwYIKwYBBQUHMAGGF2h0dHA6Ly9v
# Y3NwLnNlY3RpZ28uY29tMA0GCSqGSIb3DQEBDAUAA4ICAQAD6j2N0azN+hl6k6bK
# B5/U6VuSOs93ZBb3Pczy9VtBIKu4947Z5GwL0aFngIxl+GSuLFrJgPruBCRvKJEJ
# sm7kv+LQ1COVCEG9tZ+IRtr4ocUoa53lgdFaENlS0N4wgkZkbQEPv+x+1lSjYh+T
# 4JeL9mUznT7Erc6Sp5dWLka5sMP/m3GZi6oJPdPcsCKWagH7m2H2xDGIyHJC5PdH
# 9phvi/KmhkktiSVTNNqVeV5bWdX2zhRE6UTfz0IcMoCL996lFIydXxOCE4MNDHDM
# 0as4lnTiT/KHMccO6l8c9TnUVgmpci9ar1IABZ2U1XUkYjGGSn9MC3EHDP9V39Vu
# BVvZ33/BEV/EWSRrf07T7jFplKX+gQr/UOqPGMlE7ZJ72UaUkNJy7bVl3bcLKzdp
# jIHzLkf/4MVa1V7w8wqCv5W4gOnRGTlud5UMARbRM8BPxR/CXYXoMmIOD8pmTk2a
# xgRL4LG8XtuchISdCHRmtacAmLGq5XSYSVTHTXADlO48iDKh3HM2r98LSF6f0sG1
# 2d8V9Jn7C3wDUieOxuKj4MdWrW+hiJU2kF87v6eH00HgCFFc2V0+CvfOCMn7juzS
# 41jLaINcBlKWQ/fKb/uDLfWOW73z1I2lFY7Xj8tQ1XYtK5eREjWItM8jpl1cbQOc
# 88btR+0XS2TmboE/141+va2PWzGCBiYwggYiAgEBMGgwVDELMAkGA1UEBhMCR0Ix
# GDAWBgNVBAoTD1NlY3RpZ28gTGltaXRlZDErMCkGA1UEAxMiU2VjdGlnbyBQdWJs
# aWMgQ29kZSBTaWduaW5nIENBIFIzNgIQKt9H1w0K6BeYLbYxOFZb+jANBglghkgB
# ZQMEAgEFAKBqMBkGCSqGSIb3DQEJAzEMBgorBgEEAYI3AgEEMBwGCisGAQQBgjcC
# AQsxDjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCD+lc9tO9LhGweGL/TX
# bXVQfhwuqZZuBZB7EccvM5u7DjANBgkqhkiG9w0BAQEFAASCAgCiOpJtci01uZvg
# pe5C8dD/A71Ml1CTHjsyCidrgWZSmKyNgoKzNH9w8m/vdQF0jIESqfISfgzPRVM7
# TbRhlOZ60Td+i81WfV3uTff6Gg5dGZRECIo7gKXsYWEM/qbgjoSr2fFDNTQA7UpE
# yqgWvQa8P3Trxc1oGv4mMkmv56juaBAktzeGcJnn2fk19rtYXEVeZbYy12wFatTz
# NWmyZ9P5RB4eJti4YkXxU+NPOowHZgfW49g+0Mw0F/A8qAqNawwMX4E+nH2hbWa1
# EuOCn1ssjjLcRMBtJJhtNwyhlG73BuFxvjOJlSJNj35CxW4ypg5IIQB+fzp9Ke51
# KXP3mHee3iBWkryTEArzhl4nJzm+nt9Mc74v+ktw9Hl6PrrHC0Qpn2R8EyguygNE
# HsVAu6B4IteI0fdSNJzkBQ7+AG3FmCZ/aZV2Ig/H5OL4hbfm9gVdGIw4Tdd0IOK4
# DLLqCSXqbDsOeop6j66MLxqC613hU+wXSay54wcWwvzNI+CHd21ZFOGj+FZEWl4M
# 3SIx58ZOa9nx55XylpgKOuCpua5jXkQsgOTjb4yJDBHXBEkStv+X+RXi/kHsE6Wr
# +9J4Ufykh8Q0Ei2hKuxyvMMzLcl504/sCjuy6gzPhvZkqEp1Gr/w+wiwifwmJswj
# BhRr8S+0F+u2SU45id5eFf3gZ2dpjKGCAyMwggMfBgkqhkiG9w0BCQYxggMQMIID
# DAIBATBqMFUxCzAJBgNVBAYTAkdCMRgwFgYDVQQKEw9TZWN0aWdvIExpbWl0ZWQx
# LDAqBgNVBAMTI1NlY3RpZ28gUHVibGljIFRpbWUgU3RhbXBpbmcgQ0EgUjQxAhEA
# 507yVbBQT/rbpt/3/IujFTANBglghkgBZQMEAgIFAKB5MBgGCSqGSIb3DQEJAzEL
# BgkqhkiG9w0BBwEwHAYJKoZIhvcNAQkFMQ8XDTI2MDcwNzE0NTc0MVowPwYJKoZI
# hvcNAQkEMTIEMPq9h1eP7DA5oQJ8EGsz9YDepAwbTPl+yHWgs9M34GtMnwfv81yh
# PblhRjG/oCSAjDANBgkqhkiG9w0BAQEFAASCAgBV4wpvULEcat8VNboMVB+g/B9+
# LhfdOsCSlbjwb1dVlNxC3Lt9YbTSfnGUledufQVluoIAcYedxZhG0zNhrySlvipV
# l+2ce3K5Uv782Z8fda6YSj7OIm8mduwkQWK0T8HchGEmNVPULU5qJeSXGL1RZ1Ip
# dmSTNH9R+Jpo0uWXAhbN3SfMIPGxKEeltqeZfwP1ya7Dt6mW4BvZxmtyH67MWlwx
# zZlJ0FnG74oYuALJIrG5T8Y3LiVyN/NtqGE7Ntb7cmGeygwQ8WCQa6t0q9jcBdSg
# Glbh3jognmoCh2rl8MxRSRNb0iR5Kd7IZM6lbny2A682DyWeq4uvw+rnMHGK9e9x
# vP47MjN8Lxn5Jrs+pzRREEuPBtU7AX278yLOAB+kUwRTCXi8KlzVrEjYS4wVjirj
# m7M/w0a6ec9sBXPt8hLjoWBeYIDCGLSEu2QM6oN3YIcBTagAg1TDMmLSp1kJF27A
# +SLftxRzBfRBR45FpXWNwQuyu8K0C2JJexJmtA97fAm5z9TnbEE6fUk5bE0ro6+d
# W00Bse/oHlxBZnqhtFihfTjHYRRS7vudx/zQJQC5ITVNpafjYRnoAfxA3u6O8aNo
# OfwkCdruefBqph/RWV7aBc4SmCDRNB2j/eydSU/zqNqLBzF8DVNuvYBQXNfTUEZl
# ZVkiqitEd3oEMpHAbg==
# SIG # End signature block
