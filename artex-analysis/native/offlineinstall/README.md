# Inventário do instalador offline

Esta etapa só consulta metadados. Não abre discos, não particiona e não grava. O CLI aceita `--inventory` ou `--plan --disk da1 --build-id <id> --image-sha256 <sha> --tree-sha256 <sha>`. O plano sempre informa `canWrite:false`, `sourceIntegrityVerified:false` e `zeroStateUnknown:true`. A confirmação futura `ERASE <hash do plano>` vincula serial, geometria, origem e snapshot; ela ainda não é aceita por nenhum comando.

Somente discos inteiros de tipos suportados, sem consumidores/partições reconhecidos nem acessos abertos, com serial inequívoco e geometria suportada, podem constar no plano. Isso não comprova que seus bytes estejam vazios. Referências GEOM incompletas, ciclos, XML inesperado, usos desconhecidos, boot/montagens/swap não resolvidos e mudanças entre duas capturas recusam o inventário. ZFS, nullfs e outros usos sem resolução completa ainda não são suportados.

O futuro ambiente de instalação será uma raiz CD9660 construída da árvore CE selada, com kernel e bibliotecas do mesmo ABI, EFI original verificado e `init_script` exclusivo. Esse script precisará preparar somente devfs/tmpfs privados e o console, sem executar o rc/instalador web da Netgate, habilitar interfaces ou iniciar serviços. O payload gzip permanece no CD, sem carregar o UFS de 4 GiB na RAM. O manifesto deverá autenticar também `filesystem.mtree`, pois o digest da árvore não inclui flags UFS.

Antes de existir um writer serão necessários boot validado, verificação integral do payload, confirmação explícita, revalidação imediatamente anterior à escrita, GPT/FSID exclusivos e comparação após gravação em duas VMs isoladas. Este código não satisfaz essas etapas nem torna uma ISO instalável.

Contrato de referência: XML [GEOM do FreeBSD](https://github.com/freebsd/freebsd-src/blob/main/sys/geom/geom_dump.c) e [geração oficial de ISO](https://github.com/freebsd/freebsd-src/blob/main/release/amd64/mkisoimages.sh). O formato CE 2.9.2 ainda requer confirmação nativa.
