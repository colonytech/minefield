UNAME_S := $(shell uname -s)

.PHONY: all metal clean bench

all:
ifeq ($(UNAME_S),Darwin)
	$(MAKE) metal
else
	@echo "Native Metal binaries build on macOS Apple Silicon; see particleaccelerator for NVIDIA CUDA."
endif

metal: ../bin/minefield_softspace_nodes_metal ../bin/minefield_mainnet_metal

../bin/minefield_softspace_nodes_metal: minefield_softspace_nodes.mm
	@mkdir -p ../bin
	clang++ -std=c++17 -O3 -Wall -Wextra -Werror -ObjC++ -fobjc-arc \
		-framework Metal -framework Foundation \
		minefield_softspace_nodes.mm -o ../bin/minefield_softspace_nodes_metal

../bin/minefield_mainnet_metal: minefield_mainnet_metal.mm
	@mkdir -p ../bin
	clang++ -std=c++17 -O3 -Wall -Wextra -Werror -ObjC++ -fobjc-arc \
		-framework Metal -framework Foundation \
		minefield_mainnet_metal.mm -o ../bin/minefield_mainnet_metal

bench: all
	../bin/minefield_softspace_nodes_metal --nodes 4194304 --oneshot
	../bin/minefield_mainnet_metal --self-test

clean:
	rm -f ../bin/minefield_softspace_nodes_metal ../bin/minefield_mainnet_metal
