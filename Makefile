CXX      := g++
CXXFLAGS := -O3 -std=c++17 -Wall -Wextra -Wpedantic -Iinclude
LDFLAGS  :=

BIN_DIR  := bin
SEQ_BIN  := $(BIN_DIR)/seq_aggregator
OMP_BIN  := $(BIN_DIR)/omp_aggregator
GEN_BIN  := $(BIN_DIR)/gen_pcap

.PHONY: all clean test

all: $(SEQ_BIN) $(OMP_BIN) $(GEN_BIN)

$(BIN_DIR):
	mkdir -p $(BIN_DIR)

$(SEQ_BIN): src/seq_aggregator.cpp include/pcap_format.h include/flow.h include/packet_parser.h | $(BIN_DIR)
	$(CXX) $(CXXFLAGS) src/seq_aggregator.cpp -o $(SEQ_BIN) $(LDFLAGS)

$(OMP_BIN): src/omp_aggregator.cpp include/pcap_format.h include/flow.h include/packet_parser.h include/pcap_resync.h | $(BIN_DIR)
	$(CXX) $(CXXFLAGS) -fopenmp src/omp_aggregator.cpp -o $(OMP_BIN) $(LDFLAGS) -fopenmp

$(GEN_BIN): src/gen_pcap.cpp include/pcap_format.h | $(BIN_DIR)
	$(CXX) $(CXXFLAGS) src/gen_pcap.cpp -o $(GEN_BIN) $(LDFLAGS)

test: all
	python3 scripts/validate_tshark.py

clean:
	rm -rf $(BIN_DIR)
