// SPDX-License-Identifier: AGPL-3.0-only
package imagebuild

import (
	"encoding/json"
	"regexp"

	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/safejson"
)

type cryptoBuildRecord struct {
	SchemaVersion      int    `json:"schemaVersion"`
	Directory          string `json:"directory"`
	BuildID            string `json:"buildId"`
	TreeSHA256         string `json:"treeSha256"`
	LabOnly            bool   `json:"labOnly"`
	ImageCreated       bool   `json:"imageCreated"`
	ProductionApproved bool   `json:"productionApproved"`
}

func selectCryptoBuild(records map[string][]byte, buildID string) (cryptoBuildRecord, error) {
	var selected cryptoBuildRecord
	if !regexp.MustCompile(`^[a-f0-9]{32}$`).MatchString(buildID) || len(records) > 64 {
		return selected, ErrSource
	}
	for name, data := range records {
		var record cryptoBuildRecord
		var fields map[string]json.RawMessage
		if !regexp.MustCompile(`^/root/artex-image-stage-[0-9]{1,12}[.]assembled[.]json$`).MatchString(name) ||
			safejson.Decode(data, &record, 32768, false) != nil || json.Unmarshal(data, &fields) != nil || len(fields) != 7 {
			return cryptoBuildRecord{}, ErrSource
		}
		if record.BuildID != buildID {
			continue
		}
		if selected.Directory != "" || name != record.Directory+".assembled.json" || record.SchemaVersion != 1 ||
			!record.LabOnly || record.ProductionApproved || record.ImageCreated ||
			!regexp.MustCompile(`^[a-f0-9]{64}$`).MatchString(record.TreeSHA256) {
			return cryptoBuildRecord{}, ErrSource
		}
		selected = record
	}
	if selected.Directory == "" {
		return selected, ErrSource
	}
	return selected, nil
}

type cryptoChecks struct {
	CertificateImported bool `json:"certificateImported"`
	PrivateKeyImported  bool `json:"privateKeyImported"`
	KeyMatches          bool `json:"keyMatches"`
	FingerprintMatches  bool `json:"fingerprintMatches"`
	PasswordHashed      bool `json:"passwordHashed"`
	PasswordVerified    bool `json:"passwordVerified"`
}

func parseCryptoChecks(data []byte) (cryptoChecks, error) {
	var checks cryptoChecks
	var fields map[string]json.RawMessage
	if safejson.Decode(data, &checks, 4096, false) != nil || json.Unmarshal(data, &fields) != nil || len(fields) != 6 {
		return cryptoChecks{}, ErrSource
	}
	return checks, nil
}

// The program never imports pfSense configuration, opens a path, or prints its
// synthetic request. Environment-dependent OpenSSL failures become booleans.
const cryptoProbePHP = `
ini_set('display_errors','0');ini_set('display_startup_errors','0');ini_set('log_errors','0');
$answer=['certificateImported'=>false,'privateKeyImported'=>false,'keyMatches'=>false,'fingerprintMatches'=>false,'passwordHashed'=>false,'passwordVerified'=>false];
try{
 $raw=file_get_contents('php://stdin',false,null,0,16385);
 if($raw===false || strlen($raw)>16384){throw new RuntimeException();}
 $request=json_decode($raw,true,8,JSON_THROW_ON_ERROR);
 if(!is_array($request) || array_keys($request)!==['certificate','privateKey','certificateSha256','password']){throw new RuntimeException();}
 foreach($request as $value){if(!is_string($value)){throw new RuntimeException();}}
 if(!preg_match('/^[a-f0-9]{64}$/D',$request['certificateSha256']) || !preg_match('/^[A-Za-z0-9_-]{43}$/D',$request['password'])){throw new RuntimeException();}
 $certificate=@openssl_x509_read($request['certificate']);$answer['certificateImported']=$certificate!==false;
 $key=@openssl_pkey_get_private($request['privateKey']);$answer['privateKeyImported']=$key!==false;
 if($certificate!==false && $key!==false){$answer['keyMatches']=@openssl_x509_check_private_key($certificate,$key);}
 if($certificate!==false){$answer['fingerprintMatches']=@openssl_x509_fingerprint($certificate,'sha256')===$request['certificateSha256'];}
 $hash=@password_hash($request['password'],PASSWORD_BCRYPT,['cost'=>12]);$answer['passwordHashed']=is_string($hash);
 if(is_string($hash)){$answer['passwordVerified']=@password_verify($request['password'],$hash);}
}catch(Throwable $e){}
echo json_encode($answer,JSON_THROW_ON_ERROR)."\n";
`
