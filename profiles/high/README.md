# Perfil High

Alvo: processadores mais potentes e RAM a partir de 8 GiB. O [perfil](profile.json) reutiliza o núcleo deste repositório; não há fork do código defensivo. A diferença planejada é a seleção do modelo analítico e seus limites de recursos. Modelo local, seleção automática de recursos e benchmarks ainda não foram implementados. Os limites de segurança e a validação local das decisões continuam comuns.

No PC do projeto, `pfsense high` fica ao lado de `pfsense ligth`. A primeira pasta contém o perfil e uma cópia verificada do instalador original em `artifacts/media/netgate-installer-v1.2-RELEASE-amd64.iso`; o código compartilhado fica na segunda. O caminho `sharedCore.source` do perfil publicado aponta para a raiz do repositório; o perfil local aponta para a pasta irmã.

A ISO continua sendo o Netgate Installer v1.2, requer Internet para instalar a base e não é uma ISO pfSense personalizada ou offline. SHA-256: `f55dc289eeda16c9698db092c93b3f26a36fdacaadc4fab67876530bd3aeae96`. A mídia e as VMs ficam fora do Git.
