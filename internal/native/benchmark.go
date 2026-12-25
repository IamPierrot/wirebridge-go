//go:build wbbench

package native

/*
#include <wirebridge/go_benchmark.h>
*/
import "C"

func prepareMMT() bool { return bool(C.wb_prepare_mmt()) }

func runMMT(n int, useGo bool) bool { return bool(C.wb_run_mmt(C.uint64_t(n), C.bool(useGo))) }
