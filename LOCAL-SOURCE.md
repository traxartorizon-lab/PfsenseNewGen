# Leitura local verificável

`pfsense-ligth -local-source -compact` lê somente a configuração fixa `/usr/local/etc/pfsense-ligth/local-source.json`. O adaptador FreeBSD captura política, regras e EVE JSONL antes de processar o lote. Recusa caminhos relativos, links, arquivos especiais, hardlinks, permissões de escrita por terceiros, ACLs inseguras e alterações durante a leitura. Configuração e documentos têm limite de 64 KiB; EVE, de 8 MiB. Outros sistemas recusam esse modo.

A configuração contém `schemaVersion: 1`, `purpose` (`synthetic_lab` ou `sensor`), `policyPath`, `rulesPath`, `evePath`, `collectorId` e `interfaceId`. Arquivos e diretórios ancestrais precisam pertencer a root. O usuário do agente precisa apenas de leitura; logs reais não precisam ser legíveis por todos.

O modo local recusa flags de arquivo, identidade, envelopes e retiming. `-analysis none` é o padrão; OpenAI exige seleção explícita e credenciais. `fixture` não é permitido nesse modo. A configuração fixa deve autorizar o canal também na política e nas regras EVE.

`provenance.verified` confirma as verificações do arquivo local. Não autentica o processo Suricata nem seu reinício. A identidade aleatória da sessão ocupa o campo legado `sensorBootId`; não oferece deduplicação persistente entre execuções. Um escritor root continua sendo confiável. Logs sendo alterados durante o lote são recusados; tail, rotação e checkpoints ainda não estão implementados.

O verificador `cmd/local-source-lab` é uma ferramenta fixa do operador para a VM isolada. Cria uma observação sintética recente, executa o agente como `nobody`, testa permissões, links e tentativa de sobrescrever a identidade, e remove somente seus próprios arquivos. Não substitui configuração existente, não usa rede e não aplica regras `pf`.

Implementação baseada nas interfaces oficiais [openat](https://man.freebsd.org/cgi/man.cgi?query=openat&sektion=2) e [ACL do FreeBSD](https://raw.githubusercontent.com/freebsd/freebsd-src/releng/15.0/sys/sys/acl.h). Resultado da validação: [LOCAL-SOURCE-VALIDATION.json](LOCAL-SOURCE-VALIDATION.json). **Bloqueios continuam simulados.**
