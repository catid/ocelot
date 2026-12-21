package ocelot

func CPUHasSSSE3ForTest() bool {
	return cpuHasSSSE3()
}

func NewThreadPoolFailAtForTest(maxThreads, failAtTid uint32) (*ThreadPool, error) {
	return newThreadPoolImpl(maxThreads, failAtTid)
}

func (p *ThreadPool) StatsForTest() (workers uint32, created, dispatches, wakeups uint64) {
	return p.stats()
}
