import { Test } from '@nestjs/testing';
import { HealthController } from './health.controller';
import { HealthService } from './health.service';

describe('HealthService', () => {
  it('reports liveness with exactly { status: "ok" }', () => {
    const service = new HealthService();

    expect(service.check()).toStrictEqual({ status: 'ok' });
  });

  it('does not report dependency or readiness details', () => {
    const result = new HealthService().check();

    expect(Object.keys(result)).toEqual(['status']);
  });
});

describe('HealthController', () => {
  it('returns the result of the injected HealthService', async () => {
    const check = jest.fn().mockReturnValue({ status: 'ok' });
    const moduleRef = await Test.createTestingModule({
      controllers: [HealthController],
      providers: [{ provide: HealthService, useValue: { check } }],
    }).compile();

    const controller = moduleRef.get(HealthController);

    expect(controller.check()).toStrictEqual({ status: 'ok' });
    expect(check).toHaveBeenCalledTimes(1);
    await moduleRef.close();
  });
});
