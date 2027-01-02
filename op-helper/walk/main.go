// opwalk drives avault-op by hand, the way avault does: for a walk on a real 1Password account with
// made-up entries. It is a tool for the people who check the helper; nothing ships it.
//
// The token is the first line of input and goes nowhere but onto the helper's pipe. It is never
// printed. No value is printed either: a value is shown as its length and the first 8 hex digits of
// its SHA-256, a one-time code as its length. Titles and field names are printed, so walk only on
// entries made up for it.
//
//	opwalk PATH-TO-avault-op        (token on the first line of input, then commands)
//
// Commands, one a line:
//
//	open [VAULT-ID[,VAULT-ID...]]        without ids: every vault the token opens
//	version
//	list VAULT-ID | item VAULT-ID ITEM-ID | read VAULT-ID ITEM-ID FIELD[,FIELD...]
//	every SECONDS TIMES version
//	sleep SECONDS
package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

var proxyVariables = []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "NO_PROXY", "no_proxy"}

func now() string { return time.Now().UTC().Format("15:04:05.000Z") }

type walk struct {
	to     io.WriteCloser
	from   io.Reader
	nextID uint64
	asked  map[string][]int // requests to 1Password, by op
	took   map[string][]int64
}

func (w *walk) ask(op string, request map[string]any) (map[string]any, bool) {
	w.nextID++
	request["op"], request["id"] = op, w.nextID
	body, _ := json.Marshal(request)
	frame := make([]byte, 4+len(body))
	binary.BigEndian.PutUint32(frame[:4], uint32(len(body)))
	copy(frame[4:], body)
	started := time.Now()
	if _, err := w.to.Write(frame); err != nil {
		fmt.Printf("%s %-7s the helper took no request: it has ended\n", now(), op)
		return nil, false
	}
	var head [4]byte
	if _, err := io.ReadFull(w.from, head[:]); err != nil {
		fmt.Printf("%s %-7s no answer: the helper has ended\n", now(), op)
		return nil, false
	}
	answer := make([]byte, binary.BigEndian.Uint32(head[:]))
	if _, err := io.ReadFull(w.from, answer); err != nil {
		fmt.Printf("%s %-7s half an answer\n", now(), op)
		return nil, false
	}
	took := time.Since(started).Milliseconds()
	var parsed map[string]any
	if err := json.Unmarshal(answer, &parsed); err != nil {
		fmt.Printf("%s %-7s an answer that is not JSON (%d bytes)\n", now(), op, len(answer))
		return nil, false
	}
	if requests, ok := parsed["requests"].(float64); ok {
		w.asked[op] = append(w.asked[op], int(requests))
	}
	w.took[op] = append(w.took[op], took)
	mask(parsed)
	shown, _ := json.Marshal(parsed)
	fmt.Printf("%s %-7s ms=%d bytes=%d %s\n", now(), op, took, len(answer), shown)
	return parsed, true
}

// mask replaces every value and every one-time code of a read answer by what can be printed.
func mask(answer map[string]any) {
	values, _ := answer["values"].([]any)
	for _, entry := range values {
		value, _ := entry.(map[string]any)
		if text, ok := value["value"].(string); ok {
			raw, err := base64.StdEncoding.DecodeString(text)
			if err != nil {
				value["value"] = "not base64"
				continue
			}
			sum := sha256.Sum256(raw)
			value["value"] = fmt.Sprintf("len=%d sha256_8=%s", len(raw), hex.EncodeToString(sum[:4]))
		}
		if code, ok := value["code"].(string); ok {
			value["code"] = fmt.Sprintf("len=%d", len(code))
		}
	}
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: opwalk PATH-TO-avault-op   (token on the first line of input, then commands)")
		os.Exit(2)
	}
	input := bufio.NewReaderSize(os.Stdin, 64*1024)
	line, err := input.ReadString('\n')
	token := strings.TrimSpace(line)
	if token == "" || (err != nil && line == "") {
		fmt.Fprintln(os.Stderr, "opwalk: no token on the first line of input")
		os.Exit(2)
	}

	path, err := filepath.Abs(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, "opwalk: not a path:", os.Args[1])
		os.Exit(2)
	}
	helper := exec.Command(path)
	helper.Env = []string{}
	for _, name := range proxyVariables {
		if value, ok := os.LookupEnv(name); ok {
			helper.Env = append(helper.Env, name+"="+value)
		}
	}
	helper.Dir = "/"
	to, _ := helper.StdinPipe()
	from, _ := helper.StdoutPipe()
	if err := helper.Start(); err != nil {
		fmt.Fprintln(os.Stderr, "opwalk: the helper did not start:", err)
		os.Exit(1)
	}
	fmt.Printf("%s START helper pid=%d proxy_variables=%d\n", now(), helper.Process.Pid, len(helper.Env))
	w := &walk{to: to, from: from, asked: map[string][]int{}, took: map[string][]int64{}}

	alive := true
	for alive {
		line, err := input.ReadString('\n')
		words := strings.Fields(line)
		if len(words) > 0 {
			alive = w.command(words, token)
		}
		if err != nil {
			break
		}
	}
	to.Close()
	status := 0
	if err := helper.Wait(); err != nil {
		status = helper.ProcessState.ExitCode()
	}
	fmt.Printf("%s END helper exit=%d\n", now(), status)

	ops := make([]string, 0, len(w.asked))
	for op := range w.asked {
		ops = append(ops, op)
	}
	sort.Strings(ops)
	for _, op := range ops {
		fmt.Printf("SUM %-7s times=%d requests=%v ms=%v\n", op, len(w.asked[op]), w.asked[op], w.took[op])
	}
}

func (w *walk) command(words []string, token string) bool {
	switch {
	case words[0] == "open" && len(words) <= 2:
		request := map[string]any{"token": token}
		if len(words) == 2 {
			request["vaults"] = strings.Split(words[1], ",")
		}
		_, alive := w.ask("open", request)
		return alive
	case words[0] == "version" && len(words) == 1:
		_, alive := w.ask("version", map[string]any{})
		return alive
	case words[0] == "list" && len(words) == 2:
		_, alive := w.ask("list", map[string]any{"vault": words[1]})
		return alive
	case words[0] == "item" && len(words) == 3:
		_, alive := w.ask("item", map[string]any{"vault": words[1], "item": words[2]})
		return alive
	case words[0] == "read" && len(words) == 4:
		_, alive := w.ask("read", map[string]any{"vault": words[1], "item": words[2], "fields": strings.Split(words[3], ",")})
		return alive
	case words[0] == "sleep" && len(words) == 2:
		if seconds, err := strconv.Atoi(words[1]); err == nil && seconds >= 0 && seconds <= 3600 {
			time.Sleep(time.Duration(seconds) * time.Second)
			return true
		}
	case words[0] == "every" && len(words) == 4 && words[3] == "version":
		seconds, errSeconds := strconv.Atoi(words[1])
		times, errTimes := strconv.Atoi(words[2])
		if errSeconds == nil && errTimes == nil && seconds >= 1 && times >= 1 && times <= 1000 {
			for round := 1; round <= times; round++ {
				if _, alive := w.ask(words[3], map[string]any{}); !alive {
					return false
				}
				if round < times {
					time.Sleep(time.Duration(seconds) * time.Second)
				}
			}
			return true
		}
	}
	fmt.Printf("%s ?       not a command: %s\n", now(), strings.Join(words, " "))
	return true
}
