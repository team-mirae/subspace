// SPDX-License-Identifier: BSD-2-Clause

//go:build !linux && !darwin

package bypass

import "errors"

func bind(int, Iface) error { return errors.New("bypass: unsupported platform") }
func unbind(int) error      { return nil }

// CanMark is not supported on this platform.
func CanMark() error { return errors.New("bypass: unsupported platform") }

// Default is not supported on this platform.
func Default(string) (Iface, error) { return Iface{}, errors.New("bypass: unsupported platform") }
