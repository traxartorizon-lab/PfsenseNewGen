# Automação PF em laboratório

O verificador `cmd/artex-lab-enforce` exercita decisões preventivas nativas contra o PF real de uma VM isolada. É uma ferramenta fixa do operador, sem argumentos, sem acesso pela IA e sem serviço de produção. O resultado só pode ser considerado validado quando registrado em `PF-LAB-VALIDATION.json`.

O teste usa uma interface TAP nova, sem bridge ou nova rota padrão. Um emissor restrito gera somente ARP e ICMP entre três endereços fixos de documentação. Uma observação EVE sintética é normalizada e admitida pela política local; as intenções de origem e destino alimentam tabelas privadas na âncora `userrules/artex_lab`. Os testes comparam passagem, bloqueio de origem, envio roteado para o destino, controle independente, liberação manual e expiração curta. Uma segunda observação exige resposta ARTEX sintética validada antes da aplicação. Não usa malware nem chama um modelo remoto.

O adaptador exige root, interface virtual própria e endereços fixos do laboratório. Verifica a chamada `userrules/*` nas regras em execução, mantém exclusividade e valida a propriedade da âncora antes das alterações. O conjunto principal de regras precisa permanecer igual. A limpeza trata somente as regras, tabelas e interface criadas pelo teste; falha de limpeza impede declarar sucesso.

O lock fica no diretório protegido da instalação, pois `/var/run` desta base permite escrita por terceiros. O TAP recém-criado é aberto exclusivamente, validado pelo descritor e ajustado para `root:root 0600`; o sysctl global permanece intacto. Nomes de tabelas qualificados são aceitos somente com o sufixo exato da âncora do teste.

O script de execução exige a VM do projeto, disco esperado, duas interfaces Hyper-V em switches privados e um frame do console inspecionado. Não execute o verificador em um firewall de produção. A sobrevivência de leases após falha de processo, coleta contínua, ações autenticadas do NOC e persistência das exceções ainda precisam de implementação.

Esta base não fornece os utilitários jail nem `if_epair.ko`; o TAP evita instalar componentes externos para o teste. Referências: [regras PF no pfSense](https://docs.netgate.com/pfsense/en/latest/firewall/pf-ruleset.html), [pfctl](https://man.freebsd.org/cgi/man.cgi?query=pfctl&sektion=8), [tap](https://man.freebsd.org/cgi/man.cgi?query=tap&sektion=4). Esse teste não comprova detecção de ataques reais nem desempenho no hardware alvo.
