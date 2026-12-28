# pfSenseNewGen — defesa local e NOC

Complemento para o pfSense oficial, com detecção local, contenção pelo PF e monitoramento no webConfigurator, sem exigir SIEM.

## Escopo vigente

- Coleta local e Suricata oficial em modo passivo, com versão/ABI/segurança validadas antes da ativação.
- Bloqueios automáticos com evidência e identidade verificadas: origem WAN, destinos suspeitos de upload e contenção LAN conforme a cobertura disponível.
- NOC em Services → pfSenseNewGen NOC, com origens, eventos, bloqueios e medidas aplicadas.
- Desbloqueio temporário por ocorrência, novo bloqueio por evidência nova e lista de exceções explícitas.
- Perfis Light/High compartilhando o núcleo; atualizações do pfSense pela Netgate e do complemento por releases assinadas.
- Instalador para pfSense existente; ISO offline permanece uma etapa posterior, sem distribuição aprovada neste momento.

## Remoção da integração anterior

ARTEX, Norma e os provedores OpenAI foram retirados do código executável. O daemon não lê chave/modelo, não executa inferência e não mantém fila de IA. Downloads e preparadores do experimento de modelo local foram removidos. A interface não oferece configuração de IA.

Alguns nomes técnicos de arquivos, privilégios e caminhos mantêm o prefixo histórico `artex` para migrar a instalação já existente sem quebrar autenticação, rollback ou verificação da release. Isso não incorpora a ferramenta ARTEX. Os dois caminhos PHP antigos de configuração são reservados para sobrescrever código antigo e retirar a credencial privada durante a atualização assinada. Atribuições de código derivado permanecem em LICENSE/NOTICE.

## Estado e limites

A compilação FreeBSD e os testes locais dos componentes alterados foram verificados. A release LAB 0.2.0 foi aplicada na VM oficial: menu, permissões e NOC autenticado passaram nas verificações dirigidas. Isso não é aprovação para produção. A cobertura atual do laboratório não deve ser confundida com proteção completa da LAN, tráfego lateral ou IPv6. Sem telemetria, o painel deve indicar a limitação.

O escopo vigente está descrito acima. Não há garantia de ausência de vulnerabilidades nem aprovação para produção.