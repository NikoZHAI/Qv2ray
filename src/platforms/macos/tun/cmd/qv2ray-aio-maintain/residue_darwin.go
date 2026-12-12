package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var accountUUID = regexp.MustCompile("(?i)^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$")

func recordFields(path string, keys ...string) (map[string]string, error) {
	output, err := ds(append([]string{"-read", path}, keys...)...)
	if err != nil {
		return nil, err
	}
	fields := map[string]string{}
	for _, line := range strings.Split(output, "\n") {
		key, value, ok := strings.Cut(line, ": ")
		if ok {
			fields[key] = strings.TrimSpace(value)
		}
	}
	return fields, nil
}

func inspectAccount(name string) (account, error) {
	u, err := recordFields("/Users/"+name, "UniqueID", "PrimaryGroupID", "UserShell", "NFSHomeDirectory", "GeneratedUID", "Password")
	if err != nil {
		return account{}, err
	}
	g, err := recordFields("/Groups/"+name, "PrimaryGroupID", "GeneratedUID")
	if err != nil {
		return account{}, err
	}
	id, err := strconv.Atoi(u["UniqueID"])
	if err != nil || id <= 400 || id > 499 || u["PrimaryGroupID"] != strconv.Itoa(id) || g["PrimaryGroupID"] != strconv.Itoa(id) ||
		u["UserShell"] != "/usr/bin/false" || u["NFSHomeDirectory"] != "/var/empty" || u["Password"] != "*" ||
		!accountUUID.MatchString(u["GeneratedUID"]) || !accountUUID.MatchString(g["GeneratedUID"]) {
		return account{}, fmt.Errorf("专用账户 %s 的属性与安装器不符", name)
	}
	return account{name, id, u["GeneratedUID"], g["GeneratedUID"]}, nil
}

// Recognize only the exact job produced by this installer. All checks precede
// writing evidence or changing services, accounts, or PF configuration.
func inspectResidue(owner string, jobBytes []byte) (string, []account, []byte, error) {
	if err := checkRoot(plist); err != nil {
		return "", nil, nil, err
	}
	_, tail, ok := strings.Cut(string(jobBytes), "<string>"+release("")+"/")
	version, _, end := strings.Cut(tail, "/qv2ray-tund</string>")
	if !ok || !end || !validID.MatchString(version) {
		return "", nil, nil, errors.New("未知的 LaunchDaemon 程序路径")
	}
	var ids []account
	for _, name := range []string{"_qvaio_core", "_qvaio_dns"} {
		a, err := inspectAccount(name)
		if err != nil {
			return "", nil, nil, err
		}
		ids = append(ids, a)
	}
	if ids[0].ID == ids[1].ID || !bytes.Equal(jobBytes, jobData(receipt{Release: version, Owner: owner}, ids)) {
		return "", nil, nil, errors.New("LaunchDaemon 的账户、登录用户或启动参数不匹配")
	}
	if err := validateExclusiveAccounts(ids); err != nil {
		return "", nil, nil, err
	}
	if err := checkRoot(pf); err != nil {
		return "", nil, nil, err
	}
	data, err := os.ReadFile(pf)
	if err != nil {
		return "", nil, nil, err
	}
	count := bytes.Count(data, []byte(marker))
	if count > 1 || bytes.Count(data, []byte(`"`+label+`"`)) != count {
		return "", nil, nil, errors.New("PF 入口已被修改")
	}
	if count == 0 {
		return version, ids, nil, nil
	}
	if err := validatePF(data); err != nil {
		return "", nil, nil, err
	}
	return version, ids, bytes.Replace(data, []byte(marker), nil, 1), nil
}

func restoreEvidence(ids []account, baseline []byte) error {
	var previous []account
	err := load("accounts.json", &previous)
	switch {
	case err == nil:
		if !slices.Equal(ids, previous) {
			return errors.New("服务账户与保存的 UUID 不匹配")
		}
	case errors.Is(err, os.ErrNotExist):
		if err = save("accounts.json", ids); err != nil {
			return err
		}
	default:
		return err
	}
	if baseline != nil && absent(base+"/pf.before") {
		return atomic(base+"/pf.before", baseline, 0600)
	}
	return nil
}
