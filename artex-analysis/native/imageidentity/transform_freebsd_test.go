//go:build freebsd && amd64

// SPDX-License-Identifier: AGPL-3.0-only
package imageidentity

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNativeFactoryIdentityTransform(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("isolated native root laboratory required")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal("test_source_unavailable")
	}
	source := filepath.Join(filepath.Dir(self), "source/offline/firstboot-config.inc")
	factorySource := filepath.Join(filepath.Dir(self), "source/offline/factory-config.inc")
	if !protected(source, false) {
		t.Fatal("protected_transform_source_required")
	}
	if !protected(factorySource, false) {
		t.Fatal("protected_factory_source_required")
	}
	directory, err := os.MkdirTemp("/root", "artex-config-fixture-")
	if err != nil {
		t.Fatal("fixture_directory_failed")
	}
	t.Cleanup(func() { os.RemoveAll(directory) })
	roundtrip := filepath.Join(directory, "config.xml")
	before, err := os.ReadFile("/conf/config.xml")
	if err != nil {
		t.Fatal("configuration_hash_unavailable")
	}
	beforeHash := sha256.Sum256(before)
	password, err := Password()
	if err != nil {
		t.Fatal(err)
	}
	identity, err := Generate(password, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	other, err := Generate(password, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	request := struct {
		BuildID     string `json:"buildId"`
		Profile     string `json:"profile"`
		WAN         string `json:"wan"`
		LAN         string `json:"lan"`
		Password    string `json:"password"`
		Certificate string `json:"certificate"`
		PrivateKey  string `json:"privateKey"`
		Fingerprint string `json:"certificateSha256"`
	}{strings.Repeat("a", 32), "light", "hn0", "hn1", password, identity.CertificatePEM, identity.PrivateKeyPEM, identity.CertificateSHA256}
	input, err := json.Marshal(struct {
		Request any    `json:"request"`
		Other   string `json:"otherKey"`
	}{request, other.PrivateKeyPEM})
	if err != nil {
		t.Fatal("fixture_serialization")
	}
	const test = `
require $argv[1];
require $argv[2];
$data=json_decode(file_get_contents("php://stdin"),true,8,JSON_THROW_ON_ERROR);
$request=$data["request"];
$base=["system"=>["user"=>[["name"=>"admin","uid"=>"0"]],"earlyshellcmd"=>"/usr/local/libexec/artex-firstboot --initialize","enablesshd"=>""],"interfaces"=>["wan"=>["disabled"=>""],"lan"=>["disabled"=>""]],"installedpackages"=>["arteximage"=>["buildid"=>$request["buildId"]]],"custom"=>["keep"=>"unchanged"]];
$result=artex_image_transform($base,$request);
$checks=0;
$assert=function($condition)use(&$checks){if(!$condition){exit(2);} $checks++;};
$assert(password_verify($request["password"],$result["system"]["user"][0]["bcrypt-hash"]));
$assert(($result["cert"][0]["crt"]??"")===base64_encode($request["certificate"]));
$assert(($result["cert"][0]["prv"]??"")===base64_encode($request["privateKey"]));
$assert(!isset($result["system"]["earlyshellcmd"]) && !isset($result["installedpackages"]["arteximage"]) && !isset($result["system"]["enablesshd"]));
$assert(($result["interfaces"]["wan"]["if"]??"")==="hn0" && ($result["interfaces"]["lan"]["if"]??"")==="hn1");
$assert(($result["installedpackages"]["artex"]["config"][0]["enabled"]??"")==="no");
$assert(($result["custom"]??null)===$base["custom"] && isset($base["installedpackages"]["arteximage"]));
$reject=function($config,$candidate)use($assert){try{artex_image_transform($config,$candidate);}catch(Throwable $e){$assert(true);return;} $assert(false);};
$bad=$base;unset($bad["installedpackages"]["arteximage"]);$reject($bad,$request);
$bad=$base;$bad["installedpackages"]["arteximage"]["buildid"]=str_repeat("b",32);$reject($bad,$request);
$bad=$base;unset($bad["interfaces"]["wan"]["disabled"]);$reject($bad,$request);
$bad=$base;$bad["cert"]=[["refid"=>"existing"]];$reject($bad,$request);
$bad=$base;$bad["system"]["user"][]=["name"=>"other","uid"=>"2000"];$reject($bad,$request);
$bad=$request;$bad["password"]="admin";$reject($base,$bad);
$bad=$request;$bad["password"]=str_repeat("A",43);$reject($base,$bad);
$bad=$request;$bad["certificateSha256"]=str_repeat("0",64);$reject($base,$bad);
$bad=$request;$bad["privateKey"]=$data["otherKey"];$reject($base,$bad);
$bad=$request;$bad["wan"]=$bad["lan"];$reject($base,$bad);
$bad=$request;$bad["extra"]="refused";$reject($base,$bad);
require_once("/etc/inc/config.inc");
$stock=parse_xml_config("/conf.default/config.xml",[g_get("xml_rootobj")]);
$metadata=["schemaVersion"=>1,"edition"=>"CE","version"=>"2.9.2","profile"=>"light","buildId"=>$request["buildId"],"sourceSha256"=>str_repeat("a",64),"labOnly"=>true];
$prepared=artex_image_factory($stock,$metadata);
$assert(($prepared["system"]["user"][0]["bcrypt-hash"]??"")==="*" && !isset($prepared["system"]["user"][0]["password"]));
$assert(array_key_exists("disabled",$prepared["interfaces"]["wan"]) && array_key_exists("disabled",$prepared["interfaces"]["lan"]));
$initialized=artex_image_transform($prepared,$request);
$xml=dump_xml_config($initialized,g_get("xml_rootobj"));
$file=fopen($argv[3],"xb");
if($file===false || !chmod($argv[3],0600) || fwrite($file,$xml)!==strlen($xml) || !fflush($file) || !fsync($file)){exit(3);}fclose($file);
$roundtrip=parse_xml_config($argv[3],[g_get("xml_rootobj")]);
$assert(password_verify($request["password"],$roundtrip["system"]["user"][0]["bcrypt-hash"]??""));
$assert(($roundtrip["cert"][0]["prv"]??"")===base64_encode($request["privateKey"]));
echo json_encode(["checks"=>$checks,"privateDataPrinted"=>false]);
`
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/local/bin/php", "-r", test, "--", source, factorySource, roundtrip)
	cmd.Env = []string{"PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/bin", "LC_ALL=C"}
	cmd.Dir = "/"
	cmd.Stdin = bytes.NewReader(input)
	var output privateOutput
	cmd.Stdout = &output
	cmd.Stderr = io.Discard
	cmd.WaitDelay = time.Second
	if cmd.Run() != nil || output.exceeded {
		t.Fatal("native_identity_transform_checks_failed")
	}
	var result struct {
		Checks             int  `json:"checks"`
		PrivateDataPrinted bool `json:"privateDataPrinted"`
	}
	if json.Unmarshal(output.Bytes(), &result) != nil || result.Checks != 22 || result.PrivateDataPrinted {
		t.Fatal("native_identity_check_count")
	}
	after, err := os.ReadFile("/conf/config.xml")
	if err != nil || sha256.Sum256(after) != beforeHash {
		t.Fatal("native_configuration_changed")
	}
	t.Log("22 identity checks passed; native factory XML roundtrip; configuration unchanged; no credential or private key printed")
}
