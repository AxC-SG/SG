import { fireEvent, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { api } from '../../api/client';
import { renderWithProviders } from '../../test/test-utils';
import { ExceptionRequestDialog } from './ExceptionRequestDialog';
import type { ExceptionType } from './types';

function open(type: ExceptionType) {
  const request = vi.spyOn(api, 'requestFindingSuppression').mockResolvedValue({} as never);
  renderWithProviders(<ExceptionRequestDialog findingId="f-1" type={type} initialReason="Because" onClose={() => undefined} />);
  return { request, submit: () => screen.getByRole('button', { name: 'Submit Request' }) };
}

describe('ExceptionRequestDialog', () => {
  afterEach(() => vi.restoreAllMocks());

  it('needs no compensating control for a false positive', async () => {
    const fp = open('FALSE_POSITIVE');
    expect(fp.submit()).toBeEnabled();
    fireEvent.click(fp.submit());
    await waitFor(() => expect(fp.request).toHaveBeenCalledWith('f-1', {
      reason: 'Because', compensatingControl: null, proposedSuppressedUntil: null, exceptionType: 'FALSE_POSITIVE' }));
  });

  it('needs an expiry but no control for a deferral', () => {
    const deferred = open('DEFERRED');
    expect(deferred.submit()).toBeDisabled();
    fireEvent.change(screen.getByLabelText('Expires'), { target: { value: '2099-06-30' } });
    expect(deferred.submit()).toBeEnabled();
  });

  it('requires both an expiry and a compensating control for an accepted risk', async () => {
    const risk = open('ACCEPTED_RISK');
    expect(risk.submit()).toBeDisabled();
    fireEvent.change(screen.getByLabelText('Expires'), { target: { value: '2099-06-30' } });
    expect(risk.submit()).toBeDisabled();
    fireEvent.change(screen.getByLabelText('Compensating control'), { target: { value: 'No inbound path' } });
    expect(risk.submit()).toBeEnabled();
    fireEvent.click(risk.submit());
    await waitFor(() => expect(risk.request).toHaveBeenCalledWith('f-1', expect.objectContaining({
      exceptionType: 'ACCEPTED_RISK', compensatingControl: 'No inbound path', proposedSuppressedUntil: '2099-06-30T00:00:00.000Z' })));
  });
});
