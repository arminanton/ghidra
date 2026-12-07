// Validate that a fresh native runtime resumes a C++ call stack and heap without replay.
#include <cstdio>
#include <memory>

extern "C" void decompiler_checkpoint(unsigned int count, int blocks, int heritage, int varnodes,
    unsigned int gate, unsigned int removals, unsigned int work, unsigned int phase)
    __attribute__((import_module("env"),import_name("decompiler_checkpoint")));

namespace {
alignas(16) unsigned char stackArea[64 * 1024];
unsigned int attempts;
unsigned int limit;
unsigned int mode;
unsigned int removals;
unsigned int workUnits;

#ifdef HOSTED_DELTA_SMOKE
constexpr int unitCount = 132;
#else
constexpr int unitCount = 4;
#endif

struct Finished {
  int value;
};

int work(int seed) {
  std::unique_ptr<int[]> state(new int[unitCount]);
  for (int i = 0; i < unitCount; ++i)
    state[i] = seed + i;
  int sum = 0;
  for (int i = 0; i < unitCount; ++i) {
    sum += state[i];
    ++workUnits;
#ifdef HOSTED_DELTA_SMOKE
    std::printf("unit %u: %d\n", workUnits, sum);
#endif
    if (mode == 2 && workUnits == limit) {
      std::fflush(stdout);
      decompiler_checkpoint(attempts, 3, 1, 12, 2, removals, workUnits, 1);
    }
    std::printf("attempt %u: %d\n", ++attempts, sum);
    if (attempts == limit && mode == 0) {
      std::fflush(stdout);
      decompiler_checkpoint(attempts, 3, 1, 12, 0, removals, workUnits, 0);
    }
    if (i == 2) {
      ++removals;
      if (mode == 1) {
        std::fflush(stdout);
        decompiler_checkpoint(attempts, 3, 1, 12, 1, removals, workUnits, 0);
      }
    }
  }
  throw Finished{sum};
}
}

extern "C" unsigned char *decompiler_asyncify_area() { return stackArea; }
extern "C" unsigned int decompiler_asyncify_capacity() { return sizeof(stackArea); }
extern "C" unsigned int decompiler_rule_attempts() { return attempts; }
extern "C" unsigned int decompiler_removals() { return removals; }
extern "C" unsigned int decompiler_work_units() { return workUnits; }
extern "C" void decompiler_configure(unsigned int after, unsigned int kind) {
  limit = after;
  mode = kind;
}

extern "C" int decompile_hosted() {
  try {
    return work(9);
  } catch (const Finished &done) {
    std::printf("result %d\n", done.value);
    return 0;
  }
}
