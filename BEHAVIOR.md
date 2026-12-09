# Análise comportamental local

`native/behavior` contém leitura restrita de `/var/log/filter.log`, validação de metadados TCP/UDP e janelas limitadas de tentativas negadas. O leitor não consome payloads de rede, ignora histórico antigo na abertura e acompanha rotação/truncamento. O formato BSD e a janela de frescor são verificados; outros formatos precisam de suporte explícito. Uma linha de syslog recebida remotamente não é autenticada apenas por ter o prefixo correto.

O detector oferece ao analisador ARTEX somente evidências quantitativas, referências pseudonimizadas e candidatos permitidos. O classificador estatístico aprende frequências normais e mantém limites máximos que o aprendizado não pode elevar. As decisões passam novamente pela política e pelo contexto atual antes de produzir intenção de bloqueio.

Uma sondagem negada de uma única direção pode oferecer somente bloqueio da origem, com prazo de até 60 segundos por admissão. Não comprova identidade do remetente, invasão ou comprometimento de um ativo LAN. Esse sinal não autoriza bloqueio de upload nem quarentena; essas ações exigem evidências e atribuição próprias. A capacidade e a memória das janelas são limitadas.

**Estado atual:** parser, janelas e integração analítica têm testes. O leitor compila para FreeBSD/amd64, mas ainda precisa de ensaio real de rotação, permissões e sobrecarga no pfSense. Não existe serviço contínuo de produção ligando essa coleta ao NOC. O ensaio PF usa evidências sintéticas e está registrado separadamente em [NOC-NATIVE-VALIDATION.json](NOC-NATIVE-VALIDATION.json).

Ainda faltam coleta de fluxos para anomalias de upload/C2, atualização dos vínculos de ativos, persistência de cursores, recuperação após falha e medição no Celeron. O classificador é estatístico; não é um LLM e não inspeciona automaticamente aplicações criptografadas ou todos os comportamentos maliciosos possíveis.
