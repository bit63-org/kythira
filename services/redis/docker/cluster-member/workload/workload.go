// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// go-redis ClusterClient writer for the cluster member scenario: the same
// counters as workload.py under its own prefix (see there). Built inside
// the go-redis checkout, so it uses that release and its go.sum. Like
// workload.py it also appends what it prints to a file, /tmp/go.log, for
// the test to read past journald's rate limit.
package main

import (
	"context"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
)

const counters = 1000

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// say prints a line and appends it to /tmp/go.log.
func say(format string, args ...any) {
	line := fmt.Sprintf(format, args...)
	fmt.Println(line)
	if f, err := os.OpenFile("/tmp/go.log", os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err == nil {
		fmt.Fprintln(f, line)
		f.Close()
	}
}

// phase is the scenario step the test is in (it writes /tmp/phase).
func phase() string {
	b, err := os.ReadFile("/tmp/phase")
	if p := strings.TrimSpace(string(b)); err == nil && p != "" {
		return p
	}
	return "-"
}

// attempts counts every INCR a node client sends, retries included: the
// ClusterClient resends a command whose connection broke, and the first
// copy may have been applied, so a counter can rightly reach the number
// of attempts but not more.
type attempts struct {
	mu sync.Mutex
	n  map[string]int64
}

func (a *attempts) DialHook(next redis.DialHook) redis.DialHook { return next }

func (a *attempts) count(cmd redis.Cmder) {
	if args := cmd.Args(); len(args) == 2 && strings.EqualFold(fmt.Sprint(args[0]), "incr") {
		a.mu.Lock()
		a.n[fmt.Sprint(args[1])]++
		a.mu.Unlock()
	}
}

func (a *attempts) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		a.count(cmd)
		return next(ctx, cmd)
	}
}

// An -ASK is followed with ASKING + the command as a pipeline.
func (a *attempts) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return func(ctx context.Context, cmds []redis.Cmder) error {
		for _, c := range cmds {
			a.count(c)
		}
		return next(ctx, cmds)
	}
}

func (a *attempts) of(key string) int64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.n[key]
}

func main() {
	ctx := context.Background()
	rc := redis.NewClusterClient(&redis.ClusterOptions{
		Addrs:    strings.Split(os.Getenv("KYTHIRA_CM_SEEDS"), ","),
		Username: os.Getenv("KYTHIRA_CM_USER"),
		Password: os.Getenv("KYTHIRA_CM_PASSWORD"),
		// Every retry goes through the cluster loop (redirects and broken
		// connections alike), where the hook below counts it: node clients
		// retrying on their own would resend unseen.
		MaxRedirects:    20,
		MaxRetries:      -1,
		MinRetryBackoff: 50 * time.Millisecond,
		MaxRetryBackoff: time.Second,
		DialTimeout:     5 * time.Second,
		ReadTimeout:     5 * time.Second,
		WriteTimeout:    5 * time.Second,
	})
	sent := &attempts{n: map[string]int64{}}
	rc.OnNewNode(func(rdb *redis.Client) { rdb.AddHook(sent) })
	for {
		if err := rc.Ping(ctx).Err(); err == nil {
			break
		} else {
			say("go: waiting for the cluster: %v", err)
		}
		time.Sleep(time.Second)
	}
	acked := make([]int64, counters)
	steady := map[string]int{}
	faulted := map[string]int{}
	ops := 0
	say("go: writing")
	for i := 0; !exists("/tmp/stop"); i = (i + 1) % counters {
		key := fmt.Sprintf("go:%d", i)
		if err := rc.Incr(ctx, key).Err(); err != nil {
			bucket := steady
			if exists("/tmp/fault") {
				bucket = faulted
			}
			name := strings.SplitN(err.Error(), " ", 2)[0]
			if bucket[name] == 0 {
				say("go: %s [%s] %s", time.Now().Format("15:04:05"), phase(), err)
			}
			bucket[name]++
			time.Sleep(50 * time.Millisecond)
			continue
		}
		acked[i]++
		ops++
	}
	lost, over := 0, 0
	for n := 0; n < counters; n++ {
		key := fmt.Sprintf("go:%d", n)
		var v int64
		var err error
		for attempt := 0; attempt < 20; attempt++ {
			v, err = rc.Get(ctx, key).Int64()
			if err == redis.Nil {
				v, err = 0, nil
			}
			if err == nil {
				break
			}
			time.Sleep(500 * time.Millisecond)
		}
		if err != nil {
			say("go: read-back failed: %v", err)
			os.Exit(1)
		}
		if v < acked[n] {
			lost++
			say("go: %s = %d < %d acknowledged", key, v, acked[n])
		} else if v > sent.of(key) {
			over++
			say("go: %s = %d > %d sent", key, v, sent.of(key))
		}
	}
	total := func(m map[string]int) int {
		t := 0
		for _, c := range m {
			t += c
		}
		return t
	}
	say("RESULT go ops=%d lost=%d over=%d steady_errors=%d fault_errors=%d steady=%v fault=%v",
		ops, lost, over, total(steady), total(faulted), steady, faulted)
}
