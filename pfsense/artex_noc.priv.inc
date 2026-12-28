<?php
/* Install in /usr/local/pkg/priv. priv.inc loads package definitions natively.
 * This grants nothing to existing login/dashboard users. Assign explicitly. */
$priv_list['page-artex-noc-read'] = [
    'name' => gettext('WebCfg - pfSenseNewGen NOC: Read'),
    'descr' => gettext('Read pfSenseNewGen NOC laboratory status. Does not authorize changes.'),
    'match' => ['artex_noc.php', 'artex_noc_api.php'],
];
$priv_list['page-artex-noc-write'] = [
    'name' => gettext('WebCfg - pfSenseNewGen NOC: Write'),
    'descr' => gettext('Read pfSenseNewGen NOC and authorize reviewed unblock actions. Does not grant shell access.'),
    'match' => ['artex_noc.php', 'artex_noc_api.php'],
];
