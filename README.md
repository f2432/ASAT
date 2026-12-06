# AETP Security Audit Toolkit (ASAT)

Ferramenta portátil de auditoria defensiva local para Windows 10/11, em PowerShell 5.1. Inclui 25 módulos, perfis Rápida, Completa e Investigação, e lançadores separados para ADMIN e USER. Gera relatórios HTML, CSV, JSON e TXT com indicação de cobertura e hashes SHA-256 dos resultados.

O ASAT não executa exploits nem faz correções automáticas. As bases de regras e CVE ficam separadas do motor. **O catálogo CVE distribuído está vazio** até serem importadas correspondências de produto e versão revistas; a ausência de alertas CVE não prova ausência de vulnerabilidades.

Consulte [as instruções, o processo de atualização e as limitações](LEIA-ME.md) antes de usar em equipamentos reais.

## Início rápido

Abra **Windows PowerShell** no computador onde pretende usar o ASAT e cole o bloco completo. Por defeito, descarrega para a pasta `ASAT` do utilizador atual. Para escolher outro destino, substitua a primeira linha por um caminho absoluto, por exemplo `$Destino = 'D:\Ferramentas\ASAT'`. A pasta final tem de estar livre; o comando não substitui uma instalação existente nem executa a auditoria automaticamente.

```powershell
& {
    $Destino = Join-Path $env:USERPROFILE 'ASAT'
    if (-not [IO.Path]::IsPathRooted($Destino)) { throw 'Use um caminho absoluto para o destino.' }
    if (Test-Path -LiteralPath $Destino) { throw "O destino já existe: $Destino" }
    $PastaPai = Split-Path -Parent $Destino
    New-Item -ItemType Directory -Path $PastaPai -Force -ErrorAction Stop | Out-Null
    $Temporario = Join-Path $PastaPai ('.ASAT-download-' + [guid]::NewGuid().ToString('N'))
    try {
        New-Item -ItemType Directory -Path $Temporario -ErrorAction Stop | Out-Null
        $Arquivo = Join-Path $Temporario 'ASAT.zip'
        Invoke-WebRequest -Uri 'https://github.com/f2432/ASAT/archive/refs/heads/main.zip' -OutFile $Arquivo -UseBasicParsing -ErrorAction Stop
        Expand-Archive -LiteralPath $Arquivo -DestinationPath $Temporario -ErrorAction Stop
        $Origem = Join-Path $Temporario 'ASAT-main'
        if (-not (Test-Path -LiteralPath (Join-Path $Origem 'ASAT.ps1'))) { throw 'O arquivo descarregado não contém o ASAT esperado.' }
        Move-Item -LiteralPath $Origem -Destination $Destino -ErrorAction Stop
        Write-Host "ASAT pronto em $Destino"
    } finally {
        if (Test-Path -LiteralPath $Temporario) { Remove-Item -LiteralPath $Temporario -Recurse -Force -ErrorAction SilentlyContinue }
    }
}
```

Depois, abra um dos seis ficheiros `.cmd` na pasta escolhida. Os lançadores ADMIN exigem **Executar como administrador**; os USER abrem normalmente. Os relatórios são gravados em `Resultados/` dentro dessa pasta. A descarga requer Internet e transfere o estado atual do ramo `main` através de HTTPS. As políticas de segurança do computador continuam a aplicar-se.

## Estado da validação

A sintaxe dos três scripts foi verificada no PowerShell 5.1. Os perfis USER foram ensaiados num Windows com acesso limitado a várias APIs do sistema. Os perfis ADMIN e a exportação EVTX ainda requerem validação operacional. Consulte os detalhes no [LEIA-ME](LEIA-ME.md).
