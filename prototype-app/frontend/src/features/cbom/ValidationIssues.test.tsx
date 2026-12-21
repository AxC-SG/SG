import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { ApiError } from '../../api/client';
import { ValidationIssues } from './ValidationIssues';
import { validationIssuesOf } from './validationIssueParsing';

describe('ValidationIssues', () => {
  it('reads the issues of a rejected CBOM and lists each by field path', () => {
    const error = new ApiError('CBOM document is invalid', 422, {
      code: 'CBOM_SCHEMA_INVALID',
      issues: [
        { path: '/components/0/cryptoProperties/algorithmProperties/primitive', message: 'must be one of the allowed values' },
        { path: '', message: 'specVersion is required' },
        { path: 7, message: 'ignored' },
      ],
    });
    const issues = validationIssuesOf(error);
    expect(issues).toHaveLength(2);
    render(<ValidationIssues issues={issues} />);
    expect(screen.getByRole('group', { name: 'Validation issues' })).toHaveTextContent('2 fields failed validation:');
    expect(screen.getByText('/components/0/cryptoProperties/algorithmProperties/primitive')).toBeInTheDocument();
    expect(screen.getByText('/')).toBeInTheDocument();
  });

  it('has nothing to show for other errors', () => {
    expect(validationIssuesOf(new Error('network'))).toEqual([]);
    expect(validationIssuesOf(new ApiError('quota', 429, { code: 'QUOTA' }))).toEqual([]);
    const { container } = render(<ValidationIssues issues={[]} />);
    expect(container).toBeEmptyDOMElement();
  });
});
