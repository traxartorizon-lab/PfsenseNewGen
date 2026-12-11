# Revisão de segurança de 11/12/2026

**A varredura do código passou; a base do laboratório ainda tem pendências.** Inventário, hashes e resultados: [SECURITY-DEPENDENCIES.json](SECURITY-DEPENDENCIES.json). Não há garantia de ausência de vulnerabilidades.

- Aplicação sem módulos Go externos, pacotes npm ou Composer. PHP e bibliotecas nativas pertencem à base pfSense.
- Go atualizado para **1.27.5**, com checksum oficial, incorporando correções de JSON/MIME/HTTP. Passaram 322 verificações de teste no Windows e vet para FreeBSD. Os ensaios de tráfego no PF têm escopo descrito abaixo. [Release oficial](https://go.dev/doc/devel/release#go1.27.5).
- `govulncheck v1.10.0`: saída zero, nenhum registro de símbolo vulnerável em FreeBSD/amd64 e Windows/amd64. A base consultada informou atualização em **10/12/2026 às 21:46:02 UTC**. Isso cobre o código Go, sem cobrir as bibliotecas da base pfSense. Repetir: `./lab/Test-DependencySecurity.ps1`, com as ferramentas locais verificadas. O script não instala ferramentas e consulta `vuln.go.dev`.
- Node local atualizado para **24.24.0** após as correções **HIGH** publicadas em 09/12; checksum oficial e Authenticode válidos, 122 testes aprovados. A faixa aceita também exige 26.15.0 na linha 26. O driver Node `--openai` continua bloqueado até validação da integração em `SECURITY-NODE.json`. Node não executa no firewall. [Boletim oficial](https://nodejs.org/en/blog/vulnerability/december-2026-security-releases).

| Base observada | Pendência |
|---|---|
| nginx 1.30.7_3 | Faixa upstream da CVE-2026-132779. `ssl_early_data` ausente na configuração webConfigurator e nos includes conferidos; padrão `off`, mitigando essa condição. Teste de configuração passou. Backport/correção do fornecedor não comprovado. [Avisos](https://nginx.org/en/security_advisories.html), [diretiva](https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_early_data). |
| OpenSSL 3.5.7 | Correções posteriores 3.5.8–3.5.10; aplicabilidade e backports pendentes. [Notas oficiais](https://www.openssl-library.org/news/openssl-3.5-notes/index.html). |
| Expat 2.10.0 | Upstream 2.11.0 corrige CVE-2026-124317, CVE-2026-128241 e CVE-2026-134703. Conferir APIs usadas e backports. [Changelog](https://github.com/libexpat/libexpat/blob/R_2_11_0/expat/Changes). |
| PHP 8.5.13, curl 8.23.0, libxml2 2.15.3 e kernel | Inventariados; auditoria completa de extensões, configuração e patches pendente. |

Versões upstream servem para triagem; backports precisam de comprovação. A VM continua em redes `Private`; nenhum exploit ou amostra maliciosa foi baixado. Atualizações da base devem respeitar o canal oficial compatível do pfSense. Produção continua pendente.

A revisão do NOC corrigiu a liberação antiga que contornava a revisão do operador, acrescentou reconferência do backend antes das respostas RPC e unificou respostas em até 1 MiB. Os testes cobrem falhas, replay, revisões, restauração e nova suspeita.

O gateway passou lint e 35 verificações de contrato no PHP da VM. Esses contratos usam stubs de privilégios; autenticação/CSRF foram verificados separadamente no webConfigurator real.

O webConfigurator real passou 31 verificações de autenticação nativa, privilégios, CSRF e hashes dos arquivos do painel, incluindo logout e remoção dos usuários temporários. O NOC→PF de laboratório passou bloqueio/liberação com pacotes reais, persistência nativa e releitura do diário. O instalador passou recuperação simulada por arquivo e testes de proteção/locks no FreeBSD; a instalação completa em outra VM ainda não foi ensaiada.

O ensaio NOC nativo passou aplicação persistente, liberação, suspeita nova, exceções, expiração e limpeza; os pacotes eram ICMPv4 sintéticos. Sessões TCP/NAT, IPv6, quarentena LAN e reinício abrupto permanecem pendentes. Ver `NOC-NATIVE-VALIDATION.json` e `SECURITY-NATIVE-2026-12-09.json`.

A revisão das fontes primárias confirmou correções posteriores às versões observadas no laboratório: [OpenSSL 3.5.10](https://www.openssl-library.org/news/openssl-3.5-notes/) e [Expat 2.11.0](https://github.com/libexpat/libexpat/blob/R_2_11_0/expat/Changes). No Expat, os avisos dependem do uso do decoder de encoding, do utilitário xmlwf ou de handlers de UTF-16. Não executamos xmlwf nem recebemos XML externo no novo construtor; isso não resolve a análise dos demais consumidores da base. Backports e aplicabilidade continuam pendentes. A lista [Netgate](https://docs.netgate.com/advisories/) consultada em 10/12 permanece com avisos de 17/11 como os mais recentes. As [notas CE 2.9.2](https://docs.netgate.com/pfsense/en/latest/releases/26-07-2_2-9-2.html) confirmam PHP 8.5.13 e nginx 1.30.7, sem comprovar os backports pendentes de OpenSSL/Expat. A imagem continua restrita ao laboratório, sem aprovação de produção.
