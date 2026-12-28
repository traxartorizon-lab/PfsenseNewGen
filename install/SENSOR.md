# Integração passiva — ativação bloqueada por padrão

O serviço não instala nem inicia Suricata. Sem `/usr/local/etc/artex/sensor.json`, permanece `sensor_disabled`; a coleta PF, NOC e expiração continuam. Não criar aprovação para8.0.7: a oferta oficial inspecionada está afetada e não tem backport comprovado.

Após revisão independente de um pacote oficial seguro, o administrador root pode provisionar o JSON privado e reiniciar o serviço. O contrato exato está em `native/sensor/config.go`: schema1, enabled, aprovação CE/ABI/PHP, versões exatas, repositório, hashes do catálogo/revisão/binário/banco pkg, validade máxima7dias e recursos mínimos. Cada interface exige UUID, nomes lógico/real, hash das configurações nativas e YAML revisado, inventário completo `ruleFiles` com hashes e regras explicitamente aprovadas por interface. Esse recibo registra uma revisão externa; não substitui verificação de assinatura, segurança ou fechamento do inventário.

Os campos DHCP são kind`isc`/`kea`, path, pidPath, binary, binarySHA256 e argsSHA256. O último usa SHA-256 do JSON Go da string argv unida por NUL (`digest` no código); guardar somente o hash. Vínculos incluem início/fim e renovação; MAC/lease atribuem um ativo de rede, sem autenticar seu sistema interno.

A ativação também verifica processo real/PID/início/executável/argv, arquivos locais root/ACL/sem links, pacotes, ABI, recursos, configurações passivas sem payload/filestore/PCAP/IPS e heartbeat EVE por interface. Mudanças suspendem a cobertura. Reiniciar após alterar o recibo; não há aprovação automática por versão.

Fluxos isolados só observam bytes/tupla. Alertas e sessão bidirecional permitem destinos restritos. Isolamento LAN exige duas assinaturas aprovadas distintas e vínculo atual, com evidências posteriores ao início do lease. O rótulo é **suspeita de rede**; IPv6, tradução NAT não observada, conteúdo criptografado e tráfego lateral fora do firewall mantêm limites explícitos. Nenhum teste desta implementação comprova ataque, infecção ou exfiltração real.
