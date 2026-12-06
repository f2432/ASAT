#requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateSet('Rapida','Completa','Investigacao')][string]$Perfil = 'Completa',
    [ValidateSet('ADMIN','USER')][string]$Modo = 'USER',
    [string]$OutputRoot = (Join-Path $PSScriptRoot 'Resultados'),
    [switch]$CollectEventLogs
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$script:Version = '1.0.0'
$script:Started = Get-Date
$script:Results = New-Object System.Collections.ArrayList
$script:Coverage = New-Object System.Collections.ArrayList
$script:Inventory = @{}
$script:Rules = $null
$script:Cves = $null
$script:CurrentModule = ''
$script:ModuleChecks = 0
$script:ModuleErrors = 0
$script:RunId = [guid]::NewGuid().ToString('N')
$script:RunDir = Join-Path $OutputRoot ('ASAT_{0}_{1}' -f (Get-Date -Format 'yyyyMMdd_HHmmss'), $script:RunId.Substring(0,8))

function Add-Finding {
    param([string]$Id,[string]$Title,[string]$Severity='Informativa',[string]$Type='Informacao',
          [string]$Confidence='Confirmado',[string]$Evidence='', [string]$Recommendation='',
          [string]$Reference='', [string]$Cve='', [string]$Product='', [string]$Installed='',
          [string]$Fixed='', [string]$Cvss='', [string]$Kev='', [string]$Epss='')
    [void]$script:Results.Add([pscustomobject][ordered]@{
        Id=$Id; Modulo=$script:CurrentModule; Titulo=$Title; Gravidade=$Severity;
        Tipo=$Type; Confianca=$Confidence; Evidencia=$Evidence; Recomendacao=$Recommendation;
        Referencia=$Reference; CVE=$Cve; Produto=$Product; VersaoInstalada=$Installed;
        VersaoCorrigida=$Fixed; CVSS=$Cvss; KEV=$Kev; EPSS=$Epss; Estado='Pendente'
    })
}
function Check {
    param([scriptblock]$Action,[string]$Label)
    try { $value = & $Action; $script:ModuleChecks++; return ,$value }
    catch {
        $script:ModuleErrors++
        Add-Finding -Id 'ASAT-COVERAGE' -Title ('Não foi possível verificar: ' + $Label) -Severity 'Informativa' -Type 'Cobertura' -Confidence 'Confirmado' -Evidence $_.Exception.Message
        return $null
    }
}
function Get-Reg {
    param([string]$Path,[string]$Name)
    if (-not (Test-Path -LiteralPath $Path)) { return $null }
    return (Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop).$Name
}
function Rule {
    param([string]$Id,[bool]$Bad,[string]$Evidence)
    $r = @($script:Rules.rules | Where-Object { $_.id -eq $Id }) | Select-Object -First 1
    if ($r -and $Bad) {
        Add-Finding -Id $Id -Title $r.title -Severity $r.severity -Type 'Configuracao' -Evidence $Evidence -Recommendation $r.recommendation -Reference $r.reference
    }
}
function To-Version {
    param([string]$Text)
    if ($Text -match '^\d+(\.\d+){1,3}$') { try { return [version]$Text } catch {} }
    return $null
}
function Html {
    param([object]$Value)
    return [System.Net.WebUtility]::HtmlEncode([string]$Value)
}
function Save-Json {
    param([object]$Value,[string]$Path)
    $Value | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath $Path -Encoding UTF8
}
function Export-Partial {
    $state = [pscustomobject]@{
        schema=1; toolkitVersion=$script:Version; runId=$script:RunId;
        computer=$env:COMPUTERNAME; profile=$Perfil; mode=$Modo;
        started=$script:Started.ToString('o'); updated=(Get-Date).ToString('o');
        rulesVersion=$script:Rules.version; cveVersion=$script:Cves.version;
        cveUpdated=$script:Cves.updated; findings=@($script:Results.ToArray());
        coverage=@($script:Coverage.ToArray()); inventory=$script:Inventory
    }
    Save-Json $state (Join-Path $script:RunDir 'auditoria.json')
}
function Invoke-Module {
    param([string]$Name,[scriptblock]$Body,[int]$Index,[int]$Total)
    $script:CurrentModule = $Name
    $script:ModuleChecks = 0; $script:ModuleErrors = 0
    $before = $script:Results.Count
    $clock = [Diagnostics.Stopwatch]::StartNew()
    Write-Progress -Activity ('ASAT ' + $Perfil) -Status ("{0}/{1}: {2} | {3:n0}s" -f $Index,$Total,$Name,((Get-Date)-$script:Started).TotalSeconds) -PercentComplete ([int](100*($Index-1)/$Total))
    try { & $Body } catch {
        $script:ModuleErrors++
        Add-Finding -Id 'ASAT-MODULE' -Title 'Erro no módulo' -Severity 'Informativa' -Type 'Cobertura' -Evidence $_.Exception.Message
    }
    $clock.Stop()
    $state = if ($script:ModuleChecks -eq 0) { 'NaoAvaliado' } elseif ($script:ModuleErrors -gt 0) { 'Parcial' } else { 'Avaliado' }
    [void]$script:Coverage.Add([pscustomobject]@{Modulo=$Name; Estado=$state; Verificacoes=$script:ModuleChecks; Falhas=$script:ModuleErrors; Resultados=($script:Results.Count-$before); Segundos=[math]::Round($clock.Elapsed.TotalSeconds,2)})
    Export-Partial
}

if (-not [Environment]::OSVersion.Platform.ToString().Equals('Win32NT')) { throw 'ASAT requer Windows.' }
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$isAdmin = ([Security.Principal.WindowsPrincipal]$identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if ($Modo -eq 'ADMIN' -and -not $isAdmin) { throw 'O lançador ADMIN requer uma consola elevada. Use o lançador USER para uma auditoria limitada.' }
if ($Modo -eq 'USER' -and $isAdmin) { Write-Warning 'Sessão elevada: o modo USER será executado com permissões administrativas efetivas.' }
if ($CollectEventLogs -and ($Perfil -ne 'Investigacao' -or $Modo -ne 'ADMIN')) { throw 'A exportação de EVTX exige Investigacao/ADMIN e o parâmetro explícito -CollectEventLogs.' }
New-Item -ItemType Directory -Path $script:RunDir -Force | Out-Null
$script:RunDir = (Resolve-Path -LiteralPath $script:RunDir).Path
$script:Rules = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'Data\rules.json') -Raw -Encoding UTF8 | ConvertFrom-Json
$script:Cves = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'Data\cve.json') -Raw -Encoding UTF8 | ConvertFrom-Json

$modules = [ordered]@{}
$modules['01 Sistema operativo'] = {
    $os = Check { Get-CimInstance Win32_OperatingSystem } 'sistema operativo'
    if ($os) {
        $script:Inventory.os = [pscustomobject]@{Caption=$os.Caption; Version=$os.Version; Build=$os.BuildNumber; Architecture=$os.OSArchitecture; LastBoot=$os.LastBootUpTime}
        if ($os.BuildNumber -notmatch '^\d+$') { Add-Finding -Id 'OS-BUILD' -Title 'Build não identificada' -Type 'Cobertura' }
    }
}
$modules['02 Atualizacoes Windows'] = {
    $updates = Check { @(Get-HotFix -ErrorAction Stop | Select-Object HotFixID,InstalledOn) } 'histórico de atualizações'
    if ($null -ne $updates) {
        $script:Inventory.hotfixes = @($updates)
        $recent = @($updates | Where-Object { $_.InstalledOn -and $_.InstalledOn -gt (Get-Date).AddDays(-45) })
        Rule 'UPD-STALE' ($updates.Count -gt 0 -and $recent.Count -eq 0) ('Atualizações listadas: ' + $updates.Count + '; nenhuma nos últimos 45 dias. O histórico pode estar incompleto.')
    }
    $pending = Check { Get-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired' 'RebootRequired' } 'reinício pendente'
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { Rule 'UPD-REBOOT' $true 'Chave RebootRequired presente.' }
}
$modules['03 Software instalado'] = {
    $apps = Check {
        @(foreach ($path in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*','HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*')) {
            Get-ItemProperty $path -ErrorAction SilentlyContinue | Where-Object { $_.PSObject.Properties['DisplayName'] -and $_.DisplayName } | Select-Object DisplayName,DisplayVersion,Publisher,InstallDate
        })
    } 'software instalado'
    if ($null -ne $apps) { $script:Inventory.software = @($apps | Sort-Object DisplayName,DisplayVersion -Unique) }
}
$modules['04 CVE com correspondencia revista'] = {
    $entries = @($script:Cves.entries)
    if ($entries.Count -eq 0) {
        Add-Finding -Id 'CVE-DATA' -Title 'Catálogo CVE sem entradas de aplicabilidade' -Type 'Cobertura' -Evidence 'Não há correspondências revistas; ausência de alertas CVE não significa ausência de vulnerabilidades.' -Recommendation 'Importar catálogo revisto de fabricantes através de Update-ASAT.ps1.'
    } else {
        $apps = if ($script:Inventory.ContainsKey('software')) { @($script:Inventory.software) } else { @() }
        foreach ($app in $apps) {
            foreach ($entry in $entries) {
                if ($app.Publisher -ne $entry.publisher -or $app.DisplayName -ne $entry.product) { continue }
                $installed = To-Version $app.DisplayVersion
                $min = To-Version $entry.minVersion
                $fixed = To-Version $entry.fixedVersion
                if (-not $installed -or -not $min -or -not $fixed) { continue }
                $script:ModuleChecks++
                if ($installed -ge $min -and $installed -lt $fixed) {
                    Add-Finding -Id ('CVE-' + $entry.cve) -Title ('Versão potencialmente afetada: ' + $app.DisplayName) -Severity $entry.severity -Type 'Vulnerabilidade conhecida' -Confidence 'Possivel' -Evidence ('Fabricante/produto/versão exatos; versão ' + $app.DisplayVersion + '. Confirmar edição e condições no aviso do fabricante.') -Recommendation ('Confirmar aplicabilidade e atualizar para ' + $entry.fixedVersion + ' ou posterior.') -Reference $entry.reference -Cve $entry.cve -Product $app.DisplayName -Installed $app.DisplayVersion -Fixed $entry.fixedVersion -Cvss $entry.cvss -Kev $entry.kev -Epss $entry.epss
                }
            }
        }
    }
}
$modules['05 Antivirus'] = {
    $av = Check { @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction Stop | Select-Object displayName,productState) } 'produtos antivírus'
    if ($null -ne $av) { $script:Inventory.antivirus = @($av); Rule 'AV-NONE' ($av.Count -eq 0) 'Nenhum produto reportado pelo SecurityCenter2.' }
    $defender = Check { Get-MpComputerStatus -ErrorAction Stop | Select-Object AMServiceEnabled,AntivirusEnabled,RealTimeProtectionEnabled,AntivirusSignatureLastUpdated } 'estado do Microsoft Defender'
    if ($defender) { $script:Inventory.defender = $defender; Rule 'AV-REALTIME' ($defender.AntivirusEnabled -and -not $defender.RealTimeProtectionEnabled) 'Defender com proteção em tempo real desativada.' }
}
$modules['06 Firewall'] = {
    $fw = Check { @(Get-NetFirewallProfile -ErrorAction Stop | Select-Object Name,Enabled,DefaultInboundAction) } 'perfis de firewall'
    if ($null -ne $fw) { $script:Inventory.firewall = @($fw); foreach ($p in $fw) { Rule 'FW-OFF' (-not $p.Enabled) ('Perfil: ' + $p.Name) } }
}
$modules['07 BitLocker'] = {
    $vols = Check { @(Get-BitLockerVolume -ErrorAction Stop | Select-Object MountPoint,VolumeStatus,ProtectionStatus,EncryptionPercentage) } 'volumes BitLocker'
    if ($null -ne $vols) { $script:Inventory.bitlocker = @($vols); foreach ($v in $vols) { if ($v.MountPoint -eq $env:SystemDrive) { Rule 'ENC-SYSTEM' ($v.ProtectionStatus -ne 'On') ('Volume do sistema: ' + $v.ProtectionStatus) } } }
}
$modules['08 UAC e elevacao'] = {
    $uac = Check { Get-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'EnableLUA' } 'UAC'
    if ($null -ne $uac) { Rule 'UAC-OFF' ([int]$uac -eq 0) ('EnableLUA=' + $uac) }
}
$modules['09 SMB'] = {
    $smb1 = Check { (Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -ErrorAction Stop).State } 'SMBv1'
    if ($smb1) { Rule 'SMB1-ON' ($smb1 -eq 'Enabled') ('SMB1Protocol=' + $smb1) }
    $server = Check { Get-SmbServerConfiguration -ErrorAction Stop | Select-Object EnableSMB1Protocol,RequireSecuritySignature } 'configuração do servidor SMB'
    if ($server) { Rule 'SMB1-ON' ([bool]$server.EnableSMB1Protocol) 'Servidor SMBv1 ativado.' }
}
$modules['10 Ambiente de trabalho remoto'] = {
    $rdp = Check { Get-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections' } 'RDP'
    if ($null -ne $rdp) {
        $nla = Check { Get-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'UserAuthentication' } 'NLA'
        Rule 'RDP-NLA' ([int]$rdp -eq 0 -and $null -ne $nla -and [int]$nla -eq 0) 'RDP ativo sem NLA.'
        $script:Inventory.rdp = [pscustomobject]@{Enabled=([int]$rdp -eq 0); NLA=$nla}
    }
}
$modules['11 WinRM e acesso remoto'] = {
    $svc = Check { Get-Service WinRM -ErrorAction Stop | Select-Object Status,StartType } 'serviço WinRM'
    if ($svc) { $script:Inventory.winrm = $svc; Rule 'REMOTE-WINRM' ($svc.Status -eq 'Running') 'WinRM em execução; confirmar necessidade e restrições de rede.' }
}
$modules['12 Administradores locais'] = {
    $admins = Check { @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop | Select-Object Name,ObjectClass,PrincipalSource) } 'grupo Administradores'
    if ($null -ne $admins) { $script:Inventory.localAdministrators = @($admins | ForEach-Object { [pscustomobject]@{Type=$_.ObjectClass; Source=$_.PrincipalSource; NameHash=(([BitConverter]::ToString(([Security.Cryptography.SHA256]::Create()).ComputeHash([Text.Encoding]::UTF8.GetBytes($_.Name)))).Replace('-','').Substring(0,12)) } }); Rule 'ADMIN-MANY' ($admins.Count -gt 3) ('Total de membros: ' + $admins.Count + '; nomes omitidos do relatório.') }
}
$modules['13 Contas locais'] = {
    $accounts = Check { @(Get-LocalUser -ErrorAction Stop | Select-Object Enabled,PasswordRequired,PasswordExpires,LastLogon) } 'contas locais'
    if ($null -ne $accounts) { $script:Inventory.localAccounts = [pscustomobject]@{Total=$accounts.Count; Enabled=@($accounts | Where-Object Enabled).Count}; Rule 'ACCOUNT-NOPASS' (@($accounts | Where-Object { $_.Enabled -and -not $_.PasswordRequired }).Count -gt 0) 'Existe conta ativa sem requisito de palavra-passe; identidade omitida.' }
}
$modules['14 Servicos'] = {
    $services = Check { @(Get-CimInstance Win32_Service -ErrorAction Stop | Select-Object Name,State,StartMode,PathName,StartName) } 'serviços'
    if ($null -ne $services) {
        $script:Inventory.services = @($services | Select-Object Name,State,StartMode,PathName)
        foreach ($s in $services) { if ($s.StartMode -eq 'Auto' -and $s.PathName -match '^\S+\s+[^"/]' -and $s.PathName -match 'Program Files') { Add-Finding -Id 'SVC-PATH' -Title 'Caminho de serviço a rever' -Severity 'Baixa' -Type 'Exposicao' -Confidence 'Possivel' -Evidence ($s.Name + ': caminho sem aspas; confirmar permissões da pasta.') -Recommendation 'Rever caminho e permissões com o responsável pelo software.' } }
    }
}
$modules['15 Processos'] = {
    $procs = Check { @(Get-CimInstance Win32_Process -ErrorAction Stop | Select-Object ProcessId,Name,ExecutablePath) } 'processos'
    if ($null -ne $procs) { $script:Inventory.processes = @($procs | Select-Object ProcessId,Name,ExecutablePath) }
}
$modules['16 Arranque automatico'] = {
    $startup = Check { @(Get-CimInstance Win32_StartupCommand -ErrorAction Stop | Select-Object Name,Command,Location) } 'arranque automático'
    if ($null -ne $startup) { $script:Inventory.startup = @($startup) }
}
$modules['17 Tarefas agendadas'] = {
    $tasks = Check { @(Get-ScheduledTask -ErrorAction Stop | Select-Object TaskName,TaskPath,State) } 'tarefas agendadas'
    if ($null -ne $tasks) { $script:Inventory.tasks = @($tasks) }
}
$modules['18 Portas de escuta'] = {
    $ports = Check { @(Get-NetTCPConnection -State Listen -ErrorAction Stop | Select-Object LocalAddress,LocalPort,OwningProcess) } 'portas TCP de escuta'
    if ($null -ne $ports) { $script:Inventory.listeners = @($ports) }
}
$modules['19 Rede e proxy'] = {
    $adapters = Check { @(Get-NetAdapter -ErrorAction Stop | Where-Object Status -eq 'Up' | Select-Object Name,InterfaceDescription,Status) } 'adaptadores ativos'
    if ($null -ne $adapters) { $script:Inventory.adapters = @($adapters) }
    $proxy = Check { Get-Reg 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' 'ProxyEnable' } 'proxy do utilizador'
    if ($null -ne $proxy) { $script:Inventory.proxyEnabled = ([int]$proxy -eq 1) }
}
$modules['20 Ficheiro hosts'] = {
    $hosts = Check { @(Get-Content -LiteralPath (Join-Path $env:SystemRoot 'System32\drivers\etc\hosts') -ErrorAction Stop | Where-Object { $_.Trim() -and -not $_.Trim().StartsWith('#') }) } 'ficheiro hosts'
    if ($null -ne $hosts) { $script:Inventory.hostsActiveLines = $hosts.Count; Rule 'HOSTS-ENTRIES' ($hosts.Count -gt 0) ('Entradas ativas: ' + $hosts.Count + '; conteúdo omitido por privacidade.') }
}
$modules['21 Navegadores'] = {
    $apps = if ($script:Inventory.ContainsKey('software')) { @($script:Inventory.software) } else { @() }
    $browsers = @($apps | Where-Object { $_.DisplayName -match '^(Google Chrome|Mozilla Firefox|Microsoft Edge|Brave)' } | Select-Object DisplayName,DisplayVersion,Publisher)
    $script:Inventory.browsers = $browsers
    $script:ModuleChecks++
}
$modules['22 Canais de eventos'] = {
    $names = @('Security','System','Application','Microsoft-Windows-PowerShell/Operational','Microsoft-Windows-Windows Defender/Operational','Microsoft-Windows-TaskScheduler/Operational','Microsoft-Windows-Sysmon/Operational')
    $channels = @()
    foreach ($name in $names) {
        $log = Check { Get-WinEvent -ListLog $name -ErrorAction Stop | Select-Object LogName,IsEnabled,RecordCount } ('canal ' + $name)
        if ($log) { $channels += $log }
    }
    $script:Inventory.eventChannels = $channels
}
$modules['23 Eventos de autenticacao'] = {
    $events = Check { @(Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625; StartTime=(Get-Date).AddDays(-7)} -MaxEvents 500 -ErrorAction Stop | Select-Object TimeCreated,Id) } 'falhas de autenticação dos últimos 7 dias'
    if ($null -ne $events) { $script:Inventory.failedLogons7d = $events.Count; Rule 'AUTH-FAILURES' ($events.Count -ge 25) ('Pelo menos ' + $events.Count + ' eventos 4625; limite de leitura 500. Investigar contexto.') }
}
$modules['24 Permissoes e executaveis'] = {
    $paths = @($env:ProgramFiles,${env:ProgramFiles(x86)}) | Where-Object { $_ -and (Test-Path -LiteralPath $_) }
    $sample = @()
    foreach ($path in $paths) {
        $files = Check { @(Get-ChildItem -LiteralPath $path -Filter '*.exe' -File -ErrorAction Stop | Select-Object -First 100 FullName,Length) } ('executáveis em ' + $path)
        if ($null -ne $files) { $sample += $files }
    }
    $limit = if ($Perfil -eq 'Investigacao') { 100 } else { 30 }
    $script:Inventory.executables = @($sample | Select-Object -First $limit | ForEach-Object {
        $sig = $null
        try { $sig = (Get-AuthenticodeSignature -LiteralPath $_.FullName -ErrorAction Stop).Status.ToString() } catch { $sig = 'Indeterminado' }
        $hash = ''
        try { $hash = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256 -ErrorAction Stop).Hash } catch { $script:ModuleErrors++ }
        [pscustomobject]@{Path=$_.FullName; Length=$_.Length; Signature=$sig; SHA256=$hash}
    })
    foreach ($file in @($sample | Select-Object -First 10)) {
        $acl = Check { Get-Acl -LiteralPath $file.FullName -ErrorAction Stop } ('ACL de ' + $file.FullName)
        if ($acl) {
            $worldWrite = @($acl.Access | Where-Object {
                $_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -in @('Everyone','Todos','S-1-1-0') -and
                (($_.FileSystemRights -band [Security.AccessControl.FileSystemRights]::WriteData) -ne 0)
            })
            if ($worldWrite.Count -gt 0) { Add-Finding -Id 'ACL-WORLD-WRITE' -Title 'Executável com escrita para Todos' -Severity 'Elevada' -Type 'Configuracao' -Evidence $file.FullName -Recommendation 'Confirmar necessidade e corrigir ACL com o responsável pelo software.' }
        }
    }
    $script:ModuleChecks++
}
$modules['25 Indicadores e cronologia'] = {
    $since = if ($Perfil -eq 'Investigacao') { (Get-Date).AddDays(-30) } else { (Get-Date).AddDays(-7) }
    $events = Check { @(Get-WinEvent -FilterHashtable @{LogName='System'; Id=7045; StartTime=$since} -MaxEvents 100 -ErrorAction Stop | Select-Object TimeCreated,Id) } 'instalação de serviços'
    if ($null -ne $events) { $script:Inventory.serviceInstallEvents = @($events); Rule 'IOC-SERVICE' ($events.Count -gt 0) ($events.Count.ToString() + ' instalações de serviço no período; verificar legitimidade.') }
    if ($Perfil -eq 'Investigacao') {
        $script:Inventory.timeline = @($events | Select-Object TimeCreated,Id)
        if ($CollectEventLogs) {
            $dest = Join-Path $script:RunDir 'Artefactos'
            New-Item -ItemType Directory -Path $dest -Force | Out-Null
            foreach ($log in @('System','Application','Security')) {
                try { & wevtutil.exe epl $log (Join-Path $dest ($log + '.evtx')); if ($LASTEXITCODE -ne 0) { throw ('wevtutil saiu com código ' + $LASTEXITCODE) }; $script:ModuleChecks++ }
                catch { $script:ModuleErrors++; Add-Finding -Id 'ARTIFACT-ERROR' -Title ('Falha ao exportar ' + $log) -Type 'Cobertura' -Evidence $_.Exception.Message }
            }
        }
    }
}

$selected = if ($Perfil -eq 'Rapida') { @('01 Sistema operativo','02 Atualizacoes Windows','03 Software instalado','04 CVE com correspondencia revista','05 Antivirus','06 Firewall','08 UAC e elevacao','10 Ambiente de trabalho remoto','14 Servicos','15 Processos','16 Arranque automatico','18 Portas de escuta','21 Navegadores','22 Canais de eventos','25 Indicadores e cronologia') } else { @($modules.Keys) }
$i = 0
foreach ($name in $selected) { $i++; Invoke-Module -Name $name -Body $modules[$name] -Index $i -Total $selected.Count }
Write-Progress -Activity ('ASAT ' + $Perfil) -Completed

$technical = Join-Path $script:RunDir 'auditoria.json'
$findings = @($script:Results.ToArray())
$coverage = @($script:Coverage.ToArray())
$findings | Export-Csv -LiteralPath (Join-Path $script:RunDir 'resultados.csv') -NoTypeInformation -Encoding UTF8
$coverage | Export-Csv -LiteralPath (Join-Path $script:RunDir 'cobertura.csv') -NoTypeInformation -Encoding UTF8
$real = @($findings | Where-Object { $_.Tipo -ne 'Cobertura' })
$priority = @($real | Where-Object { $_.Gravidade -in @('Critica','Elevada','Moderada') })
$lines = @("ASAT $script:Version | $Perfil/$Modo", "Computador: $env:COMPUTERNAME", "Início: $($script:Started.ToString('o'))", "Módulos avaliados: $(@($coverage | Where-Object Estado -eq 'Avaliado').Count)/$($coverage.Count)", "Falhas de cobertura: $(@($coverage | Where-Object Estado -ne 'Avaliado').Count)", "Resultados prioritários: $($priority.Count)", "Base CVE: $($script:Cves.version), atualizada $($script:Cves.updated)", 'A ausência de resultados não prova segurança.', '')
foreach ($item in $priority) { $lines += ('[{0}] {1}: {2} | {3}' -f $item.Gravidade,$item.Modulo,$item.Titulo,$item.Recomendacao) }
$lines | Set-Content -LiteralPath (Join-Path $script:RunDir 'recomendacoes.txt') -Encoding UTF8
$coverageRows = ($coverage | ForEach-Object { '<tr><td>'+ (Html $_.Modulo) +'</td><td>'+ (Html $_.Estado) +'</td><td>'+ $_.Verificacoes +'</td><td>'+ $_.Falhas +'</td></tr>' }) -join "`n"
$findingRows = ($findings | ForEach-Object { '<tr><td>'+ (Html $_.Id) +'</td><td>'+ (Html $_.Gravidade) +'</td><td>'+ (Html $_.Confianca) +'</td><td>'+ (Html $_.Tipo) +'</td><td>'+ (Html $_.Titulo) +'</td><td>'+ (Html $_.Evidencia) +'</td><td>'+ (Html $_.Produto) +'</td><td>'+ (Html $_.VersaoInstalada) +'</td><td>'+ (Html $_.VersaoCorrigida) +'</td><td>'+ (Html $_.CVE) +'</td><td>'+ (Html $_.CVSS) +'</td><td>'+ (Html $_.KEV) +'</td><td>'+ (Html $_.EPSS) +'</td><td>'+ (Html $_.Recomendacao) +'</td><td>'+ (Html $_.Referencia) +'</td></tr>' }) -join "`n"
$html = @"
<!doctype html><html lang="pt-PT"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>ASAT - Auditoria</title><style>body{font:16px/1.5 Segoe UI,Arial,sans-serif;max-width:1200px;margin:auto;padding:2rem;color:#1b2633;background:#f6f8fb}h1,h2{color:#123c55}.card{background:white;border:1px solid #d5dfe6;border-radius:10px;padding:1.2rem;margin:1rem 0}table{border-collapse:collapse;width:100%;background:white}th,td{text-align:left;padding:.6rem;border-bottom:1px solid #dce5eb;vertical-align:top}th{background:#e8f0f5}.note{border-left:4px solid #b45309;padding:1rem;background:#fff8e8;overflow-wrap:anywhere}td{overflow-wrap:anywhere}.wide{overflow-x:auto}</style></head><body><h1>AETP Security Audit Toolkit</h1><div class="card"><strong>$(Html $env:COMPUTERNAME)</strong> · $(Html $Perfil) / $(Html $Modo)<br>$(Html ($script:Started.ToString('o'))) · Versão $(Html $script:Version)<br>Base CVE: $(Html $script:Cves.version), atualizada $(Html $script:Cves.updated)</div><p class="note">A cobertura indica o que foi possível consultar. Ausência de alertas não prova segurança. CVEs exigem confirmação das condições do fabricante.</p><h2>Cobertura</h2><table><thead><tr><th>Módulo</th><th>Estado</th><th>Verificações</th><th>Falhas</th></tr></thead><tbody>$coverageRows</tbody></table><h2>Resultados ($($findings.Count))</h2><div class="wide"><table><thead><tr><th>ID</th><th>Gravidade</th><th>Confiança</th><th>Tipo</th><th>Resultado</th><th>Evidência</th><th>Produto</th><th>Instalada</th><th>Corrigida</th><th>CVE</th><th>CVSS</th><th>KEV</th><th>EPSS</th><th>Recomendação</th><th>Referência</th></tr></thead><tbody>$findingRows</tbody></table></div></body></html>
"@
$html | Set-Content -LiteralPath (Join-Path $script:RunDir 'relatorio.html') -Encoding UTF8
$manifest = @(Get-ChildItem -LiteralPath $script:RunDir -File -Recurse | Where-Object Name -ne 'SHA256.csv' | ForEach-Object { [pscustomobject]@{Path=$_.FullName.Substring($script:RunDir.Length+1); SHA256=(Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash; Bytes=$_.Length} })
$manifest | Export-Csv -LiteralPath (Join-Path $script:RunDir 'SHA256.csv') -NoTypeInformation -Encoding UTF8
Write-Host ('ASAT concluído. Resultados: ' + $script:RunDir)
