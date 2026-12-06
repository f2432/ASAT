# AETP Security Audit Toolkit (ASAT) 1.0

Auditoria defensiva local de Windows 10/11 em PowerShell 5.1. Portátil, sem instalação e sem dependências na recolha base. Não executa exploits nem faz correções automáticas.

## Execução

Copie a pasta inteira para uma unidade local ou USB. O [README no GitHub](https://github.com/f2432/ASAT) inclui um comando para descarregar o kit diretamente para uma pasta escolhida. Escolha um dos seis lançadores `.cmd` conforme o perfil e as permissões. Execute o lançador ADMIN com **Executar como administrador**; o USER pode ser aberto normalmente. Não há menu nem elevação automática. Os lançadores aplicam `ExecutionPolicy Bypass` só ao processo iniciado; políticas institucionais e controlo de aplicações continuam a prevalecer.

| Perfil | Uso | Módulos |
|---|---|---:|
| Rápida | Triagem | 15 |
| Completa | Auditoria normal | 25 |
| Investigação | Triagem ampliada e cronologia | 25 |

Os resultados ficam em `Resultados/ASAT_data_hora_id/`. A execução USER tem cobertura limitada em áreas protegidas. O relatório `cobertura.csv` distingue Avaliado, Parcial e NaoAvaliado. Uma consulta vazia não é, por si só, prova de segurança. A pasta de resultados deve ser protegida pela equipa PTE: pode incluir nomes de programas, caminhos de processos/serviços e informação de rede. Não recolhe senhas, cookies, tokens, conteúdo de documentos ou histórico de navegação.

## Ficheiros de saída

- `relatorio.html`: relatório técnico legível sem ligação à Internet;
- `auditoria.json`: dados estruturados e inventário;
- `resultados.csv` e `cobertura.csv`: análise tabular;
- `recomendacoes.txt`: síntese acessível e prioritária;
- `SHA256.csv`: hashes SHA-256 dos ficheiros de saída (exceto o próprio manifesto).

Os resultados parciais em `auditoria.json` são atualizados após cada módulo. O relatório HTML escapa texto recolhido do sistema. Nenhuma percentagem é apresentada como probabilidade de segurança.

## CVE e regras

`Data/rules.json` é independente do motor. `Data/cve.json` começa **sem correspondências revistas**. O catálogo não tenta inferir CVEs de nomes parecidos: cada entrada deve vir de aviso do fabricante com `publisher`, `product`, `minVersion`, `fixedVersion`, `cve`, `severity` e `reference` HTTPS. A correspondência compara fabricante/produto exatos e versão numérica; o resultado é **possível** até confirmação de edição, arquitetura e condições do aviso. O histórico de hotfixes não permite determinar sozinho todas as correções cumulativas do Windows.

Prepare um JSON no formato de `Data/cve-example.json` (o exemplo é fictício e não deve ser importado como fonte real). Depois execute:

```powershell
powershell.exe -NoProfile -File .\Update-ASAT.ps1 -ReviewedCatalog .\catalogo-revisto.json -RefreshKEV
```

`-RefreshKEV` consulta o feed público da CISA e anota apenas CVEs **já presentes** no catálogo revisto. Pode omitir o parâmetro para atualização offline. O script valida esquema, intervalos e duplicados antes de substituir `cve.json`. Não descarrega a NVD inteira nem afirma uma cobertura CVE completa. O campo EPSS é opcional e deve ser obtido e datado numa futura importação revista; não é inventado pelo motor.

## Comparação

```powershell
powershell.exe -NoProfile -File .\Compare-ASAT.ps1 -Before C:\auditoria1\auditoria.json -After C:\auditoria2\auditoria.json
```

Gera `comparacao.json` com resultados novos, persistentes e ausentes na segunda auditoria, além de alterações no inventário de software. Um resultado ausente só pode ser tido como resolvido depois de comparar cobertura, perfil e versão da base CVE.

A comparação também lista serviços e membros do grupo Administradores acrescentados ou removidos quando ambos os relatórios contêm essas áreas. As identidades dos administradores são representadas apenas por hash curto; a equipa PTE deve confirmar os nomes localmente.

## Recolha explícita de registos

No modo Investigação/ADMIN, pode exportar os canais System, Application e Security para EVTX, **apenas com autorização para recolher estes dados**, executando manualmente `ASAT.ps1 -Perfil Investigacao -Modo ADMIN -CollectEventLogs`. Os lançadores nunca usam esta opção. Os EVTX podem conter dados pessoais e devem ser tratados conforme as regras da organização.

## Limitações

Esta ferramenta não substitui EDR, análise forense, avaliação de rede, análise de malware ou scanners com feeds abrangentes. Não deteta CVEs desconhecidas nem confirma exploração. Algumas APIs variam por edição do Windows, estado do Defender e privilégios; cada falha aparece na cobertura. A inspeção de executáveis é amostrada nos diretórios de topo de Program Files; não é uma pesquisa integral do disco. Eventos de autenticação são limitados a 500 e instalações de serviços a 100 por consulta. Os sinais de atividade são indícios a contextualizar, não diagnósticos de comprometimento. O modo Investigação amplia a janela temporal e permite exportação EVTX, mas não cria imagem forense do disco.

## Validação desta entrega

Os três `.ps1` passaram no analisador sintático do PowerShell 5.1. Foram executados os perfis Rápida/USER e Completa/USER neste Windows com acesso limitado às APIs do sistema; os 25 módulos foram percorridos e as recusas apareceram como falhas de cobertura. Os ficheiros gerados foram analisados como JSON/CSV e todos os hashes do manifesto de teste coincidiram. O atualizador foi ensaiado numa cópia isolada com a entrada fictícia de exemplo; o comparador produziu um JSON de comparação. **Não foram validados os perfis ADMIN, a exportação EVTX, nem a deteção real de CVE num equipamento alvo.** Antes de uso operacional, testar num Windows 10 e num Windows 11 autorizados, com e sem privilégios de administrador.
