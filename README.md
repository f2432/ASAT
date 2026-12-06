# AETP Security Audit Toolkit (ASAT)

Ferramenta portátil de auditoria defensiva local para Windows 10/11, em PowerShell 5.1. Inclui 25 módulos, perfis Rápida, Completa e Investigação, e lançadores separados para ADMIN e USER. Gera relatórios HTML, CSV, JSON e TXT com indicação de cobertura e hashes SHA-256 dos resultados.

O ASAT não executa exploits nem faz correções automáticas. As bases de regras e CVE ficam separadas do motor. **O catálogo CVE distribuído está vazio** até serem importadas correspondências de produto e versão revistas; a ausência de alertas CVE não prova ausência de vulnerabilidades.

Consulte [as instruções, o processo de atualização e as limitações](LEIA-ME.md) antes de usar em equipamentos reais.

## Início rápido

Descarregue o código e execute um dos seis ficheiros `.cmd`. Os lançadores ADMIN exigem abertura com **Executar como administrador**. A saída é gravada numa pasta `Resultados/` local, excluída deste repositório.

## Estado da validação

A sintaxe dos três scripts foi verificada no PowerShell 5.1. Os perfis USER foram ensaiados num Windows com acesso limitado a várias APIs do sistema. Os perfis ADMIN e a exportação EVTX ainda requerem validação operacional. Consulte os detalhes no [LEIA-ME](LEIA-ME.md).
