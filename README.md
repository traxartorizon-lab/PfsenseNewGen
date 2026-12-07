# pfSense Ligth — protótipo de política

Simulação local de uma política defensiva que prioriza bloquear suspeitas, conforme a preferência escolhida para o projeto. O objetivo futuro é executar coleta, decisão e contenção no próprio pfSense, sem exigir um SIEM.

**Este repositório ainda não é um pacote pfSense e não bloqueia tráfego.** Ele recebe eventos sintéticos, valida o escopo e produz decisões e um plano declarativo. Esse plano **não é uma configuração importável** do pfSense.

Ainda não há sensores, ingestão de rede autenticada, conector `pf`/pfSense, chamada de API de IA, modelo local, persistência ou reconciliação após reinício. Os nomes e níveis dos detectores chegam no evento; o protótipo não descobre uma invasão nem calcula sua classificação.

## ARTEX como analisador de logs e decisões

O requisito do projeto é integrar **ARTEX como componente analítico** para correlacionar logs e contexto, avaliar possíveis ataques e produzir classificações e recomendações estruturadas que possam acionar a contenção automática. A comunicação com um modelo OpenAI é um backend de inferência possível desse componente, não substitui a integração com ARTEX.

O snapshot preservado do ARTEX 0.3.15 (`e6ec56999175509551a1e43a3ee3b053d0941bd9`) será uma referência para revisão e adaptação. Ele é originalmente um sistema de pentest; não se presume a existência de um modo, flag ou endpoint pronto de análise defensiva. Nenhum código ou executor externo desse snapshot foi incluído neste repositório.

A integração deverá operar sem ferramentas de ataque, shell ou execução de comandos escolhidos pelo modelo. O ARTEX receberá evidências selecionadas e identificadores de ativos; sua saída precisará referenciar essas evidências. O serviço local revalidará direção, endereço, vínculo do ativo, validade temporal e política antes de aplicar uma contenção. Essa validação permite execução automática conforme a política escolhida, sem exigir aprovação humana para cada ocorrência. Se o analisador ou a API estiverem indisponíveis, as regras locais continuarão autônomas.

**Estado atual: integração ARTEX ainda não implementada.** O perfil de 8 GB exige validar uma adaptação leve antes de incluir os serviços e dependências do projeto original. O contrato de intenção está em `config/artex-analysis-plan.json`; ele não configura um servidor ARTEX existente. [Código de referência preservado](https://github.com/Hinln/ARTEX/tree/e6ec56999175509551a1e43a3ee3b053d0941bd9).

`ARTEX-ANALYSIS-REVIEW.json` registra a inspeção arquitetural de caminhos concretos. O assistente original inclui ferramentas padrão e permissões de execução; remover ferramentas pelo catálogo da interface não demonstra isolamento. O recorte analítico deverá ser separado e testado, com contexto e referências de evidência e sem executor de pentest. A inspeção não constitui auditoria de segurança completa nem integração concluída.

## Dashboard NOC demonstrativa

Abra [dashboard/index.html](dashboard/index.html) diretamente no navegador do PC. A página funciona com arquivos locais, sem instalar dependências, abrir servidor, consultar APIs ou carregar recursos de terceiros. Os quatro arquivos do diretório `dashboard` devem permanecer juntos.

A interface oferece mapa ilustrativo dos fluxos entre IP observado, gateway e ativo, série de eventos por minuto simulado, filtros por risco/ativo/busca, seleção de incidente com evidências, linha do tempo e leitura ARTEX de exemplo. Há pausa, reinício e tela cheia quando suportada pelo navegador. A preferência de movimento reduzido inicia a emulação pausada. O cenário é finito e as métricas são calculadas a partir dos eventos filtrados; alvos repetidos não duplicam a contagem de intenções ativas.

O fluxo ilustrativo respeita a política de bloquear primeiro: uma intenção preventiva é solicitada antes da leitura ARTEX de exemplo. Os segundos demonstrados são etapas fictícias, não uma medição ou promessa de latência. Solicitação, confirmação simulada e falha simulada aparecem como estados distintos. Uma falha não é contabilizada como contenção ativa. A interface não modifica a administração do pfSense nem aplica regras.

**Todos os dados são sintéticos e o ARTEX está desconectado.** O mapa representa uma topologia, sem geolocalização real. A página não recebe logs, chamadas de modelos, telemetria, sessões administrativas ou credenciais. O contrato da futura integração está em `config/dashboard-contract.json` e exige origem dos dados, autorização, distinção entre intenção e ação confirmada e indicação de dados desatualizados.

Os testes automatizados exercitam o modelo de apresentação, filtros, séries, prazos, deduplicação e referências dos elementos. A renderização e os controles em navegador ainda precisam de conferência manual; não houve validação visual automática desta versão.

## Situação de segurança em 06/12/2026

O uso em produção continua **não aprovado**. `SECURITY-BASELINE.json` registra a revisão datada de fontes oficiais de pfSense, FreeBSD e Suricata, incluindo pendências de aplicabilidade e de backports. `SECURITY-NODE.json` registra o runtime de desenvolvimento e o boletim pendente do Node.js. Esses registros não são uma auditoria de uma instalação real e não garantem ausência de vulnerabilidades.

A integridade da mídia fornecida foi verificada em 06/12/2026: o SHA-256 de `netgate-installer-v1.2-RELEASE-amd64.iso.gz` corresponde ao publicado pela Netgate, e a ISO extraída possui o mesmo tamanho e hash do conteúdo descomprimido em streaming. O registro está em `MEDIA-VERIFICATION.json`. Nenhuma imagem foi copiada, montada, executada ou modificada. Essa conferência confirma os bytes da mídia oficial; não constitui auditoria de malware ou garantia de ausência de vulnerabilidades.

O Netgate Installer oficial busca os pacotes pela Internet durante a instalação; a versão 1.2 é a do instalador e não fixa a versão do pfSense que será instalada. Os checksums oficiais se referem ao arquivo originalmente baixado e comprimido, como `.gz`; o hash da ISO descomprimida foi comparado separadamente ao conteúdo descomprimido daquele arquivo. A mídia ficará fora do versionamento do código. [Funcionamento do instalador](https://docs.netgate.com/pfsense/en/latest/install/netinstaller.html), [verificação da mídia](https://docs.netgate.com/pfsense/en/latest/install/download-installer-image.html).

## Executar

As versões de desenvolvimento declaradas em `package.json` são **Node.js `^24.23.0 || ^26.14.0`**: 24.23.0 ou posterior da linha 24, ou 26.14.0 ou posterior da linha 26. Node.js é usado pelo simulador; o runtime do futuro pacote pfSense ainda não foi escolhido. Não há dependências externas; não é necessário executar `npm install`. O programa não baixa modelos, pacotes ou amostras e os exemplos não contêm malware.

Essas versões não representam aprovação de segurança para produção. Em 06/12/2026, o projeto Node.js tinha um aviso de severidade máxima **HIGH**, anunciado em 02/12, com correções para as linhas 22, 24 e 26 previstas para 09/12/2026 ou pouco depois. Os patches e detalhes ainda precisavam ser revisados após a publicação. [Boletim oficial do Node.js](https://nodejs.org/en/blog/vulnerability/december-2026-security-releases).

O runner embutido 24.22.3 foi usado somente para testes offline com dados sintéticos. Ele não satisfaz a faixa declarada em `package.json` e não está aprovado para produção. A seleção do runtime para qualquer serviço depende de atualizar e revisar `SECURITY-NODE.json`.

Na raiz deste repositório:

```powershell
node --test
node cli.mjs config/lab.json fixtures/suspicions.jsonl
```

Os atalhos equivalentes são `npm test` e `npm run demo`. O primeiro comando executa os testes encontrados pelo Node; a quantidade e o resultado aparecem na saída. A demonstração escreve JSONL no terminal: primeiro `rule_plan`, depois uma decisão por evento e, ao final, `snapshot`.

Uma decisão `would_block` e `applicationStatus: "simulation_only"` representam intenção de bloqueio. Nenhuma regra foi aplicada, nenhuma conexão foi encerrada e nenhum equipamento foi isolado.

A CLI limita o arquivo de configuração a **64 KiB** antes de interpretar o JSON e cada linha/envelope JSONL a **16 KiB** antes de formar sua representação completa. UTF-8 inválido, JSON inválido e entradas acima desses limites interrompem a simulação. Dentro de cada envelope, o motor aplica ainda o limite de **8 KiB por evento** configurado no laboratório.

## Política de bloqueio

Um evento autorizado e válido já pode produzir bloqueio no nível `suspected`; não é necessário aguardar confirmação por IA. A preferência por contenção rápida aumenta a possibilidade de interromper tráfego legítimo.

| Nível informado pelo detector | Prazo inicial configurado |
| --- | --- |
| `suspected` | 15 minutos |
| `high` | 1 hora |
| `critical` | 4 horas |

Uma nova evidência pode estender uma entrada existente, até o limite de 4 horas contado da primeira decisão daquele episódio. Repetir o mesmo evento não renova o prazo. Uma `evidenceId` já usada também não renova ações já tratadas, mas pode justificar uma ação diferente para os endereços originalmente relacionados à observação. O relógio da simulação precisa avançar; expiração é avaliada nas chamadas ao motor, sem agendador em segundo plano.

Os limites do laboratório são 1.024 entradas ativas, 60 novas entradas por minuto, 4.096 chaves lembradas para deduplicação e **2.048 endereços em `assetBindings`**. Um ataque externo novo gera duas entradas e consome duas admissões. Eventos antigos há mais de 120 segundos ou mais de 10 segundos no futuro são rejeitados. O código também impõe tetos aos parâmetros numéricos e valida os timestamps antes de admitir ações. Esses limites de estruturas não constituem um limite medido de RAM do processo.

Cada evento admitido recebe uma revisão global crescente; suas ações compartilham essa revisão. Uma liberação condicional exige a revisão atual, impedindo que uma liberação atrasada de um episódio anterior remova uma nova admissão na mesma instância do motor. O contador não é reutilizado após expiração ou troca de identidade DHCP e rejeita novas admissões antes de transbordar. Ainda não existe persistência dessas revisões entre processos.

## Três grupos para o futuro conector

| Alias proposto | Regra declarativa | Uso |
| --- | --- | --- |
| `AI_SUSPECT_SOURCES` | WAN, entrada: bloquear origem do alias para qualquer destino | Impedir novas conexões da origem externa suspeita |
| `AI_SUSPECT_DESTS` | LAN/VLAN, entrada: bloquear qualquer origem para destino do alias | Impedir comunicação de saída para o IP suspeito |
| `AI_QUARANTINE` | LAN/VLAN, entrada: bloquear origem do alias para qualquer destino | Conter o endereço de um ativo interno identificado |

O detector `external_attack` inclui o **mesmo IP externo atribuído ao atacante** nos aliases de origem e destino; não inclui automaticamente a vítima. `suspicious_destination` inclui somente o destino externo. `lan_compromise` inclui somente o endereço interno que passou pela validação de vínculo do ativo.

O bloqueio de destino é **global nas interfaces internas configuradas**: todos os clientes perdem acesso àquele IP. Não se limita ao cliente que originou o alerta. Essa abrangência atende à política de bloquear primeiro, mas pode interromper serviços compartilhados, CDN, VPN ou destinos usados legitimamente por outros clientes.

As regras pretendidas ficam acima das permissões gerais, em todas as interfaces internas e nas duas famílias de endereços. O conector ainda terá de validar a ordem real diante de regras flutuantes, automáticas, NAT e demais configurações existentes. Aliases podem agrupar endereços IPv4 e IPv6, mas a regra também precisa cobrir a família correspondente. [Regras do pfSense](https://docs.netgate.com/pfsense/en/latest/firewall/configure.html), [aliases e famílias de endereços](https://docs.netgate.com/pfsense/en/latest/firewall/aliases-features.html).

`recovery` lista destinos de recuperação de exemplo. O protótipo não converte essa lista em permissões. A integração deverá criar exceções estreitas, preservar o acesso administrativo definido e tratar os serviços de rede necessários sem liberar acesso geral de um ativo em quarentena.

### Conexões existentes e upload

O plano informa intenção de encerrar estados relacionados ao IP remoto ou ao host em quarentena. O futuro conector deverá primeiro confirmar que aplicou a regra e depois encerrar seletivamente os estados correspondentes. Criar uma intenção não encerra uma sessão já aberta; o protótipo não acessa a tabela de estados. O tratamento de estados exige atenção especial às traduções de endereços e conexões em andamento. [Estados do firewall](https://docs.netgate.com/pfsense/en/latest/firewall/states.html).

As regras usam protocolo `any`: bloqueiam a comunicação inteira com o endereço selecionado, incluindo download e upload. Elas não identificam apenas um upload malicioso dentro de uma conexão criptografada. Conteúdo cifrado, serviços compartilhados e túneis limitam o que um sensor de rede consegue atribuir; não há descriptografia neste projeto.

## Eventos, origem e identidade do ativo

Cada linha da demonstração contém `{ receivedAt, collectorId, event }`. `receivedAt` controla o relógio da simulação. O `collectorId` da CLI é apenas uma identidade de laboratório; escrever esse valor no JSON não autentica um sensor real.

O evento contém identificadores `id` e `evidenceId`, horário `observedAt`, `detector`, `risk`, `subjectIp`, interface e forma de atribuição. Para fontes e destinos externos, `subjectIp` é sempre o IP externo e `peerIp` é o ativo interno; exige-se `attribution: "bidirectional_session"`. Isso é uma declaração validada no formato, não prova de que o protótipo observou uma sessão. Um adaptador confiável deverá demonstrá-la.

A identidade de evento inclui coletor, detector e `id`, representados como tupla para evitar colisões entre identificadores que contenham `:`. A identidade da evidência usa um namespace separado e é compartilhada entre coletores. Por exemplo, uma observação pode primeiro bloquear um destino e depois acrescentar a quarentena do ativo interno relacionado, sem renovar o bloqueio já tratado. Reutilizar a evidência para um `subjectIp` ou `peerIp` fora do conjunto original é rejeitado com `evidence_scope_changed`. A primeira admissão ocupa duas chaves de memória; uma nova ação da mesma evidência acrescenta a chave do novo evento.

Para quarentena, `subjectIp` é interno e exige `attribution: "endpoint_binding"`, `assetId` e `bindingId` correspondentes a um vínculo ainda válido em `assetBindings`. Cada vínculo exige também **`generation` inteira, positiva e segura**, começando em 1 nos exemplos. Atualizações com geração menor são rejeitadas. A mesma geração só pode repetir o mesmo registro; mudar identidade ou validade nessa geração gera conflito. Uma alteração aceita precisa usar geração maior.

Mudar `assetId` ou `bindingId` remove a intenção antiga de quarentena daquele IP; um vínculo vencido também a invalida. Renovar o mesmo vínculo com geração maior não remove a quarentena por si só. Os registros de vínculo, inclusive expirados, permanecem em memória para preservar a geração mais recente e impedir rollback, respeitando `maxAssetBindings`; não há retirada automática desses registros. Ainda não há sincronização com DHCP, ARP/ND ou inventário real, nem persistência de gerações após reinício.

IPv4 e IPv6 são normalizados e tratados separadamente. Um alerta para o IPv4 de um equipamento **não coloca automaticamente todos os IPv6 desse equipamento em quarentena**, nem o contrário. O futuro adaptador precisará acompanhar todos os endereços válidos do ativo e as mudanças de concessão ou de endereços temporários. Endereços numéricos são usados sem resolução de nomes; IPv4 mapeado/embutido em IPv6 e endereços com zona são rejeitados.

Os IPs em `protectedIps` não podem ser sujeitos de contenção. Isso não cria permissões reais de administração. Sessão bidirecional e vínculo de ativo ajudam a reduzir erros de atribuição, mas não equivalem à identidade de uma pessoa e não eliminam os riscos de NAT compartilhado ou falsificação de IP.

## Cobertura e topologia

`config/lab.json` e `fixtures/suspicions.jsonl` são exemplos de laboratório. As sub-redes, interfaces, IPs de documentação e vínculos com validade fixa não representam a rede de produção. A simulação aceita faixas de documentação como candidatos externos para permitir demonstrações sem endereços reais; isso deverá ser revisto antes de qualquer conector operacional.

O pfSense consegue atuar sobre tráfego que o atravessa. Comunicação entre dois equipamentos da mesma VLAN pode ocorrer apenas no switch e escapar tanto à detecção quanto à contenção pelo firewall. Sensores adicionais, segmentação ou controles no switch/endpoint seriam necessários para essa cobertura. Reconhecimento puramente passivo ou consultas feitas fora da rede também podem não produzir sinais observáveis no pfSense.

## Perfil Celeron, 8 GB e link de 100 Mb/s

O perfil registrado é uma premissa de projeto, não uma medição de desempenho. O modelo exato do Celeron, as interfaces de rede, os pacotes, o volume de conexões e o uso de VPN ainda precisam ser conhecidos. A Netgate destaca que recursos habilitados e inspeção de tráfego alteram o dimensionamento e tornam imprecisa a estimativa para hardware de terceiros. [Dimensionamento oficial](https://docs.netgate.com/pfsense/en/latest/hardware/size.html).

O orçamento inicial propõe um agente leve, filas e histórico limitados, um único IDS com regras seletivas e prioridade de recursos para o firewall. Como alvo preliminar a medir, reservar pelo menos 2 GiB de folga e buscar consumo do agente inferior a 256 MiB; esses valores não são limites implementados nem resultados de benchmark. A memória do IDS deve ser dimensionada após escolher suas regras e medir a carga.

Não está previsto LLM grande nesse Celeron. Uma futura API de IA poderá analisar eventos agregados de forma assíncrona, enquanto as políticas locais continuam autônomas. Atualmente não existe chamada de IA nem redundância de modelos. O protótipo também não demonstra que o equipamento sustentará 100 Mb/s com IDS, VPN e todos os serviços habilitados.

## Próxima etapa operacional

1. Tornar a mídia original acessível, conferir o artefato e seu SHA-256 contra o checksum oficial correspondente, preservando a distinção entre arquivo comprimido e imagem descomprimida.
2. Revisar os patches de Node.js após sua publicação e atualizar o runtime e `SECURITY-NODE.json` antes de habilitar qualquer serviço dependente dele.
3. Inventariar a edição/build, kernel, patches e pacotes realmente instalados no pfSense; resolver as pendências de aplicabilidade e de correção registradas em `SECURITY-BASELINE.json`.
4. Construir o pacote compatível com essa base e implementar o conector de aplicação, confirmação, reversão e encerramento seletivo de estados.
5. Implementar sensores confiáveis, ingestão autenticada, acompanhamento de vínculos/gerações e persistência com reconciliação após reinício.
6. Validar recuperação administrativa, NAT, IPv4/IPv6, expiração, reinício e carga no equipamento Celeron antes de qualquer uso em produção.

A IA é uma integração posterior e não precisa autorizar cada pacote ou cada bloqueio local. Os testes deste repositório verificam a política e a leitura limitada de arquivos em simulação; não substituem testes de tráfego, atualização ou reinício no pfSense. Nenhum link de repositório remoto ou validação de mídia é presumido por este documento.
