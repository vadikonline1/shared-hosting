package sqldump

import (
	"bytes"
	"compress/gzip"
	"io"
	"strings"
	"testing"
)

func statements(t *testing.T, in string) []string {
	t.Helper()
	s := newSplitter(strings.NewReader(in))
	var out []string
	for {
		q, err := s.next()
		if err == io.EOF {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, q)
	}
}

func TestSplitter(t *testing.T) {
	got := statements(t, "/*M!999999\\- enable the sandbox mode */ \n"+`-- a; comment
/*!50503 SET NAMES utf8mb4 */;
INSERT INTO `+"`a;b`"+` VALUES ('x;\'y''-- no','/* no */ utf8mb4_0900_ai_ci'),("q\";"); # end; of line
/* plain; */ CREATE TABLE t (a int) COLLATE=utf8mb4_0900_ai_ci;
DELIMITER ;;
/*!50003 CREATE*/ /*!50017 DEFINER=`+"`root`@`localhost`"+`*/ /*!50003 TRIGGER x BEGIN SET a=1; SET b=2; END */;;
DELIMITER ;
SELECT 5--1;
SELECT 1`)
	want := []string{
		"/*!50503 SET NAMES utf8mb4 */",
		"INSERT INTO `a;b` VALUES ('x;\\'y''-- no','/* no */ utf8mb4_0900_ai_ci'),(\"q\\\";\")",
		"CREATE TABLE t (a int) COLLATE=utf8mb4_unicode_520_ci",
		"/*!50003 CREATE*/ /*!50017 */ /*!50003 TRIGGER x BEGIN SET a=1; SET b=2; END */",
		"SELECT 5--1",
		"SELECT 1",
	}
	if len(got) != len(want) {
		t.Fatalf("%d: %q", len(got), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("%d:\n got %s\nwant %s", i, got[i], want[i])
		}
	}
	s := newSplitter(strings.NewReader("INSERT INTO a VALUES ('cut"))
	if _, err := s.next(); err == nil || err == io.EOF {
		t.Errorf("a cut dump was accepted: %v", err)
	}
}

func TestSkipped(t *testing.T) {
	for q, want := range map[string]bool{
		"CREATE DATABASE /*!32312 IF NOT EXISTS*/ `x`":        true,
		"/*!40000 DROP DATABASE IF EXISTS `x`*/":              true,
		"USE `x`":                                             true,
		"SET @@SESSION.SQL_LOG_BIN= 0":                        true,
		"SET @@GLOBAL.GTID_PURGED=''":                         true,
		"GRANT ALL ON *.* TO x":                               true,
		"DROP TABLE IF EXISTS `users`":                        false,
		"/*!40101 SET SQL_MODE=@OLD_SQL_MODE */":              false,
		"CREATE TABLE `use` (a int)":                          false,
		"/*!50001 CREATE VIEW x AS SELECT 1 AS `database` */": false,
	} {
		if skipped(q) != want {
			t.Errorf("%s: %v", q, !want)
		}
	}
}

func TestDumpDatabase(t *testing.T) {
	var gz bytes.Buffer
	w := gzip.NewWriter(&gz)
	w.Write([]byte("-- MySQL dump 10.13\n--\n-- Host: localhost    Database: shop_\n-- ---\n"))
	w.Close()
	r, err := OpenDump(&gz)
	if err != nil || DumpDatabase(r) != "shop_" {
		t.Fatal(err)
	}
	if got := DumpDatabase(strings.NewReader("-- phpMyAdmin SQL Dump\n--\n-- Database: `shop`\n")); got != "shop" {
		t.Errorf("phpMyAdmin: %q", got)
	}
}
