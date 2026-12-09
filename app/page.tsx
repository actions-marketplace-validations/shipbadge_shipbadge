import Container from '@mui/material/Container';
import Typography from '@mui/material/Typography';

export default function HomePage() {
  return (
    <Container maxWidth="md" component="main" sx={{ py: 12 }}>
      <Typography variant="h3" component="h1" gutterBottom>
        Deploylens
      </Typography>
      <Typography variant="h6" component="p" color="text.secondary">
        Deploylens — free exposure scan for AI-built apps (coming soon)
      </Typography>
    </Container>
  );
}
