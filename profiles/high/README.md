# Perfil High

Alvo: processadores mais potentes e RAM a partir de 8 GiB. O [perfil](profile.json) reutiliza o mesmo binário/núcleo, política e proveniência. A GUI nativa permite selecionar High sem chave API: o exportador aplica 60 novos bloqueios/minuto e 8.192 eventos lembrados; Light usa 30/minuto e 4.096. Ambos mantêm 128 efeitos NOC, 2.048 vínculos, uma análise simultânea e 6 chamadas/minuto. Modelo e orçamento estimado são configurados depois pela GUI privada. Seleção de perfil não comprova maior capacidade: medição concreta permanece pendente, assim como modelo local e benchmark físico.

No PC do projeto, `pfsense high` fica ao lado de `pfsense ligth`. A primeira pasta contém o perfil e uma cópia verificada do instalador original em `artifacts/media/netgate-installer-v1.2-RELEASE-amd64.iso`; o código compartilhado fica na segunda. O caminho `sharedCore.source` do perfil publicado aponta para a raiz do repositório; o perfil local aponta para a pasta irmã.

A ISO continua sendo o Netgate Installer v1.2, requer Internet para instalar a base e não é uma ISO pfSense personalizada ou offline. SHA-256: `f55dc289eeda16c9698db092c93b3f26a36fdacaadc4fab67876530bd3aeae96`. A mídia e as VMs ficam fora do Git.
