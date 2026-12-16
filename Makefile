CXX      := g++
CXXFLAGS := -O3 -std=c++17 -Wall -Wextra -Wpedantic -Iinclude
LDFLAGS  :=

BIN_DIR    := bin
SEQ_BIN    := $(BIN_DIR)/seq_aggregator
OMP_BIN    := $(BIN_DIR)/omp_aggregator
MP_BIN     := $(BIN_DIR)/mp_aggregator
HYBRID_BIN := $(BIN_DIR)/hybrid_aggregator
GEN_BIN    := $(BIN_DIR)/gen_pcap

.PHONY: all clean test gui web demo

all: $(SEQ_BIN) $(OMP_BIN) $(MP_BIN) $(HYBRID_BIN) $(GEN_BIN)

$(BIN_DIR):
	mkdir -p $(BIN_DIR)

$(SEQ_BIN): src/seq_aggregator.cpp include/pcap_format.h include/flow.h include/packet_parser.h | $(BIN_DIR)
	$(CXX) $(CXXFLAGS) src/seq_aggregator.cpp -o $(SEQ_BIN) $(LDFLAGS)

$(OMP_BIN): src/omp_aggregator.cpp include/pcap_format.h include/flow.h include/packet_parser.h include/pcap_resync.h | $(BIN_DIR)
	$(CXX) $(CXXFLAGS) -fopenmp src/omp_aggregator.cpp -o $(OMP_BIN) $(LDFLAGS) -fopenmp

$(MP_BIN): src/mp_aggregator.cpp include/pcap_format.h include/flow.h include/packet_parser.h include/pcap_resync.h | $(BIN_DIR)
	$(CXX) $(CXXFLAGS) src/mp_aggregator.cpp -o $(MP_BIN) $(LDFLAGS)

$(HYBRID_BIN): src/hybrid_aggregator.cpp include/pcap_format.h include/flow.h include/packet_parser.h include/pcap_resync.h | $(BIN_DIR)
	$(CXX) $(CXXFLAGS) -fopenmp src/hybrid_aggregator.cpp -o $(HYBRID_BIN) $(LDFLAGS) -fopenmp

$(GEN_BIN): src/gen_pcap.cpp include/pcap_format.h | $(BIN_DIR)
	$(CXX) $(CXXFLAGS) src/gen_pcap.cpp -o $(GEN_BIN) $(LDFLAGS)

test: all
	python3 scripts/validate_tshark.py

gui: all
	python3 scripts/pdc_gui.py

web: all
	python3 scripts/web_server.py

demo: all
	python3 scripts/live_demo.py

clean:
	rm -rf $(BIN_DIR)
