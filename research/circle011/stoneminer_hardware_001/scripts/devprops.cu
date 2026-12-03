// Print what the device says about one multiprocessor. build: nvcc fast/devprops.cu -o build/devprops
#include <cuda_runtime.h>
#include <cstdio>
int main() {
    cudaDeviceProp p{};
    if (cudaSetDevice(0) != cudaSuccess || cudaGetDeviceProperties(&p, 0) != cudaSuccess) return 2;
    std::printf("%s sm_%d%d\n", p.name, p.major, p.minor);
    std::printf("multiprocessors %d\n", p.multiProcessorCount);
    std::printf("registers per multiprocessor %d, per block %d\n", p.regsPerMultiprocessor, p.regsPerBlock);
    std::printf("shared bytes per multiprocessor %zu, per block %zu\n", p.sharedMemPerMultiprocessor, p.sharedMemPerBlock);
    std::printf("threads per multiprocessor %d, per block %d, warp %d\n", p.maxThreadsPerMultiProcessor, p.maxThreadsPerBlock, p.warpSize);
    std::printf("blocks per multiprocessor %d\n", p.maxBlocksPerMultiProcessor);
    std::printf("clock rate reported %d kHz\n", p.clockRate);
    return 0;
}
